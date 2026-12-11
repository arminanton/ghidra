/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.decompiler;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.DigestInputStream;
import java.util.*;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.PcodeDataTypeManager;
import ghidra.program.model.pcode.XmlEncode;
import ghidra.util.task.TaskMonitor;

/**
 * Checkpoint and resume one hosted decompile request with an explicitly supplied
 * cooperative worker. Use trusted local checkpoint storage. The worker owns the
 * native continuation and resumes its stdout at the next complete response frame.
 */
public final class HostedDecompilerSession {
	private static final String STATE = "native-image";
	private static final String STARTUP = "startup-callbacks";
	private static final String QUERIES = "function-callbacks";
	private static final String MANIFEST = "committed.json";
	private static final String WORKER_STATUS = "worker-status.json";
	private static final int VERSION = 1;
	private static final int MAX_WORKER_IMAGE = 512 * 1024 * 1024 + 4096;
	private static final int MAX_JOURNAL = 80 * 1024 * 1024;
	private static final Gson JSON = new GsonBuilder().setPrettyPrinting().create();

	private HostedDecompilerSession() {}

	/** Controls where an opted-in worker spends its checkpoint budget. */
	public enum CutMode {
		SETTLED_RULES, INSIDE_EARLY_REMOVAL, NATIVE_WORK_UNITS
	}

	/** Node executable, cooperative runner and matching native WASM module. */
	public record Worker(Path node, Path runner, Path module, CutMode cutMode) {
		public Worker(Path node, Path runner, Path module) {
			this(node, runner, module, CutMode.SETTLED_RULES);
		}

		public Worker(Path node, Path runner, Path module, boolean insideEarlyRemoval) {
			this(node, runner, module, insideEarlyRemoval ? CutMode.INSIDE_EARLY_REMOVAL :
				CutMode.SETTLED_RULES);
		}

		/** Retains the legacy flag for callers that select an in-rule mutation cut. */
		public boolean insideEarlyRemoval() {
			return cutMode == CutMode.INSIDE_EARLY_REMOVAL;
		}

		public Worker {
			Objects.requireNonNull(cutMode, "Checkpoint cut mode");
			node = node.toAbsolutePath().normalize();
			runner = runner.toAbsolutePath().normalize();
			module = module.toAbsolutePath().normalize();
		}

		List<String> start(Path image, Path status, int budget) {
			return checkpointMode(List.of(node.toString(), runner.toString(), "--module",
				module.toString(), "--checkpoint", image.toString(), "--status-file", status.toString()),
				budget);
		}

		List<String> resume(Path image, Path status) {
			return List.of(node.toString(), runner.toString(), "--module", module.toString(),
				"--resume", image.toString(), "--status-file", status.toString());
		}

		List<String> advance(Path source, Path next, Path status, int extraBudget) {
			return checkpointMode(List.of(node.toString(), runner.toString(), "--module",
				module.toString(), "--resume", source.toString(), "--checkpoint", next.toString(),
				"--status-file", status.toString()), extraBudget);
		}

		private List<String> checkpointMode(List<String> command, int budget) {
			if (budget <= 0) {
				throw new IllegalArgumentException("Checkpoint budget must be positive");
			}
			var result = new ArrayList<>(command);
			result.add(cutMode == CutMode.NATIVE_WORK_UNITS ? "--after-work-units" : "--after-rules");
			result.add(Integer.toString(budget));
			if (insideEarlyRemoval()) {
				result.add("--inside-early-removal");
				result.add("true");
			}
			return List.copyOf(result);
		}

		private WorkerIdentity identify(TaskMonitor monitor) throws Exception {
			return new WorkerIdentity(checkedCopy(node.toRealPath(), null, Integer.MAX_VALUE, monitor),
				checkedCopy(runner.toRealPath(), null, Integer.MAX_VALUE, monitor),
				checkedCopy(module.toRealPath(), null, Integer.MAX_VALUE, monitor));
		}
	}

	/** A suspended invocation has a published checkpoint and no decompile result. */
	public record Outcome(boolean suspended, DecompileResults results,
			int replayedFunctionCallbacks, int newFunctionCallbacks, WorkerProgress progress,
			String callbackJournalSha256, byte[] document, byte[] callbacks) {
		public Outcome(boolean suspended, DecompileResults results, int replayedFunctionCallbacks,
				int newFunctionCallbacks) {
			this(suspended, results, replayedFunctionCallbacks, newFunctionCallbacks, null, null, null, null);
		}

		public Outcome(boolean suspended, DecompileResults results, int replayedFunctionCallbacks,
				int newFunctionCallbacks, WorkerProgress progress) {
			this(suspended, results, replayedFunctionCallbacks, newFunctionCallbacks, progress, null, null, null);
		}

		private Outcome withProgress(WorkerProgress evidence, String journalHash) {
			return new Outcome(suspended, results, replayedFunctionCallbacks, newFunctionCallbacks,
				evidence, journalHash, document, callbacks);
		}
	}

	/** Validated worker receipt. Preserved and executed counters describe this invocation. */
	public record WorkerProgress(int version, String state, String phase, long ruleAttempts,
			long preservedRuleAttempts, long executedRuleAttempts, long workUnits,
			long preservedWorkUnits, long executedWorkUnits, long earlyRemovals,
			long preservedEarlyRemovals, long executedEarlyRemovals) {

		private static final Set<String> FIELDS = Set.of("version", "state", "phase",
			"ruleAttempts", "preservedRuleAttempts", "executedRuleAttempts", "workUnits",
			"preservedWorkUnits", "executedWorkUnits", "earlyRemovals", "preservedEarlyRemovals",
			"executedEarlyRemovals");
		private static final Set<String> WORK_PHASES = Set.of("rule", "flow-instruction",
			"heritage-varnode", "term-operand", "heritage-phi-range");

		static WorkerProgress read(Path path) throws IOException {
			if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
				throw new IOException("Hosted worker did not publish progress");
			}
			try (var stream = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
				byte[] bytes = stream.readNBytes(4097);
				if (bytes.length > 4096) {
					throw new IOException("Hosted worker progress exceeds its size limit");
				}
				return parse(JsonParser.parseString(
					new String(bytes, java.nio.charset.StandardCharsets.UTF_8)));
			}
			catch (JsonParseException e) {
				throw new IOException("Invalid hosted worker progress", e);
			}
		}

		static WorkerProgress parse(JsonElement document) throws IOException {
			if (document == null || !document.isJsonObject()) {
				throw new IOException("Hosted checkpoint lacks a structured worker receipt");
			}
			var json = document.getAsJsonObject();
			if (!json.keySet().equals(FIELDS)) {
				throw new IOException("Hosted worker progress has missing or unknown fields");
			}
			try {
				for (var field : json.entrySet()) {
					var value = field.getValue().getAsJsonPrimitive();
					if (field.getKey().equals("state") || field.getKey().equals("phase")) {
						if (!value.isString()) {
							throw new IOException("Invalid hosted worker progress phase or state");
						}
					}
					else if (!value.isNumber() || !isCounter(value.getAsBigDecimal().longValueExact())) {
						throw new IOException("Invalid hosted worker progress counter");
					}
				}
				return JSON.fromJson(json, WorkerProgress.class);
			}
			catch (JsonParseException | IllegalStateException | ArithmeticException e) {
				throw new IOException("Invalid hosted worker progress", e);
			}
		}

		void verify(boolean suspended, CutMode mode, int budget, WorkerProgress prior)
				throws IOException {
			verifyBoundary(suspended, mode, budget);
			if (preservedRuleAttempts != (prior == null ? 0 : prior.ruleAttempts) ||
				preservedWorkUnits != (prior == null ? 0 : prior.workUnits) ||
				preservedEarlyRemovals != (prior == null ? 0 : prior.earlyRemovals)) {
				throw new IOException("Hosted worker did not preserve its checkpoint counters");
			}
		}

		void verifyBoundary(boolean suspended, CutMode mode, int budget) throws IOException {
			verifyTotals();
			boolean phaseMatches = suspended ? switch (mode) {
				case SETTLED_RULES -> "rule".equals(phase);
				case INSIDE_EARLY_REMOVAL -> "inside-early-removal".equals(phase);
				case NATIVE_WORK_UNITS -> WORK_PHASES.contains(phase);
			} : "decompilation-complete".equals(phase);
			long spent = mode == CutMode.NATIVE_WORK_UNITS ? executedWorkUnits : executedRuleAttempts;
			if (!(suspended ? "suspended" : "completed").equals(state) || !phaseMatches ||
				(suspended && (budget <= 0 || spent < budget))) {
				throw new IOException("Hosted worker progress disagrees with its outcome or budget");
			}
		}

		private void verifyTotals() throws IOException {
			if (version != 1 || phase == null ||
				!consistent(ruleAttempts, preservedRuleAttempts, executedRuleAttempts) ||
				!consistent(workUnits, preservedWorkUnits, executedWorkUnits) ||
				!consistent(earlyRemovals, preservedEarlyRemovals, executedEarlyRemovals)) {
				throw new IOException("Inconsistent hosted worker progress counters");
			}
		}

		private static boolean consistent(long total, long preserved, long executed) {
			return isCounter(total) && isCounter(preserved) && isCounter(executed) &&
				preserved + executed == total;
		}

		private static boolean isCounter(long value) {
			return value >= 0 && value <= 0xffffffffL;
		}
	}

	record WorkerIdentity(String runtime, String runner, String module) {}

	record Conditions(FrozenProgramView.Identity program, String function,
			WorkerIdentity worker, String configuration) {}

	private record Manifest(int version, Conditions conditions, String nativeImage,
			String startupJournal, String functionJournal, int startupCount, int functionCount,
			String predecessorManifest, boolean requestedCutInsideEarlyRemoval,
			String requestedCutMode, int requestedBudget, WorkerProgress progress) {}

	/**
	 * Start a request and publish its checkpoint if the worker reaches an eligible boundary
	 * in the selected cut mode. The positive budget is a rule count or native work-unit count.
	 * The caller keeps the frozen program snapshot available for later resume.
	 */
	public static Outcome start(FrozenProgramView view, String entry, DecompileOptions options,
			Worker worker, int budget, Path checkpoint, int timeoutSecs, TaskMonitor monitor)
			throws Exception {
		return start(view, entry, options, worker, budget, checkpoint, timeoutSecs, monitor, false);
	}

	static Outcome start(FrozenProgramView view, String entry, DecompileOptions options,
			Worker worker, int budget, Path checkpoint, int timeoutSecs, TaskMonitor monitor,
			boolean bridgeResult) throws Exception {
		if (budget <= 0) {
			throw new IllegalArgumentException("Checkpoint budget must be positive");
		}
		checkTimeout(timeoutSecs);
		Path destination = checkpoint.toAbsolutePath().normalize();
		if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
			throw new FileAlreadyExistsException(destination.toString());
		}
		var engine = new DecompInterface();
		engine.prepareHosted(view.program(), options, bridgeResult);
		Function function = function(view, entry);
		Conditions conditions = conditions(view, function, worker, options, engine, monitor);
		var startup = new HostedQueryJournal();
		var queries = new HostedQueryJournal();
		try (var scratch = Scratch.create(destination.getParent())) {
			Path image = scratch.folder.resolve(STATE);
			Path status = scratch.folder.resolve(WORKER_STATUS);
			Outcome outcome = engine.runHosted(function, worker.start(image, status, budget), startup,
				queries, false, true, true, timeoutSecs, monitor, null, bridgeResult);
			WorkerProgress progress = WorkerProgress.read(status);
			progress.verify(outcome.suspended(), worker.cutMode(), budget, null);
			if (outcome.suspended()) {
				if (!conditions.worker().equals(worker.identify(monitor))) {
					throw new IOException("Hosted worker changed during checkpoint creation");
				}
				publish(destination, scratch.folder, STATE, conditions, startup, queries, null,
					worker.cutMode(), budget, progress, monitor);
			}
			return outcome.withProgress(progress, queries.sha256());
		}
	}

	/**
	 * Finish the original worker command in a fresh host process. The caller supplies options
	 * equivalent to the original request and an independently verified view of the same program.
	 */
	public static DecompileResults resume(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path checkpoint, int timeoutSecs, TaskMonitor monitor) throws Exception {
		return resumeWithEvidence(view, options, worker, checkpoint, timeoutSecs, monitor).results();
	}

	/** Finish the saved command and expose replayed and newly issued callback counts. */
	public static Outcome resumeWithEvidence(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path checkpoint, int timeoutSecs, TaskMonitor monitor) throws Exception {
		return continueFrom(view, options, worker, checkpoint, null, null, 0, false, timeoutSecs, monitor, false);
	}

	/**
	 * Finish the saved command and return a digest of all function callback exchanges.
	 * This additionally applies the checkpoint journal size limits to the remaining suffix.
	 */
	public static Outcome resumeWithJournalEvidence(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path checkpoint, int timeoutSecs, TaskMonitor monitor) throws Exception {
		return continueFrom(view, options, worker, checkpoint, null, null, 0, true, timeoutSecs, monitor, false);
	}

	/**
	 * Continue the saved worker for an additional budget in the selected mode. If it suspends
	 * again, publish
	 * its new generation at an absent destination. The source generation remains reusable.
	 */
	public static Outcome advance(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path checkpoint, Path nextCheckpoint, int additionalBudget,
			int timeoutSecs, TaskMonitor monitor) throws Exception {
		if (additionalBudget <= 0) {
			throw new IllegalArgumentException("Additional checkpoint budget must be positive");
		}
		Path destination = nextCheckpoint.toAbsolutePath().normalize();
		if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
			throw new FileAlreadyExistsException(destination.toString());
		}
		return continueFrom(view, options, worker, checkpoint, destination, null, additionalBudget, true,
			timeoutSecs, monitor, false);
	}

	/**
	 * Continue from a compact checkpoint and commit a recoverable delta after each supported
	 * work unit. The attempt directory must be an absent, private destination. A normally
	 * suspended worker still publishes the compact next checkpoint at the requested budget.
	 */
	public static Outcome advanceIncrementally(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path base, Path incrementalDirectory, Path nextCheckpoint, int budget,
			int timeoutSecs, TaskMonitor monitor) throws Exception {
		return advanceIncrementally(view, options, worker, base, incrementalDirectory, nextCheckpoint,
			budget, timeoutSecs, monitor, false);
	}

	static Outcome advanceIncrementally(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path base, Path incrementalDirectory, Path nextCheckpoint, int budget,
			int timeoutSecs, TaskMonitor monitor, boolean bridgeResult) throws Exception {
		if (worker.cutMode() != CutMode.NATIVE_WORK_UNITS || budget <= 0) {
			throw new IllegalArgumentException("Incremental continuation requires a positive work budget");
		}
		Path next = nextCheckpoint.toAbsolutePath().normalize();
		Path deltas = incrementalDirectory.toAbsolutePath().normalize();
		if (Files.exists(next, LinkOption.NOFOLLOW_LINKS)) {
			throw new FileAlreadyExistsException(next.toString());
		}
		privateDirectory(deltas);
		HostedIncrementalCheckpoint.forceDirectory(deltas.getParent());
		return continueFrom(view, options, worker, base, next, deltas, budget, true, timeoutSecs, monitor, bridgeResult);
	}

	/**
	 * Return the latest validated work unit in a durable attempt. The frozen session need not
	 * start a worker to compare multiple interrupted attempts from the same compact base.
	 */
	public static OptionalLong inspectIncremental(Path base, Path attempt, TaskMonitor monitor)
			throws Exception {
		var stored = readManifest(base);
		Manifest source = stored.value();
		String baseHash = HexFormat.of().formatHex(
			HostedQueryJournal.newDigest().digest(stored.bytes()));
		verifyCopy(base, null, QUERIES, source.functionJournal(), MAX_JOURNAL, monitor);
		HostedQueryJournal journal = readJournal(base.resolve(QUERIES));
		if (journal.count() != source.functionCount()) {
			throw new IOException("Invalid compact callback journal count");
		}
		var latest = HostedIncrementalCheckpoint.recover(attempt, baseHash, source.progress(),
			journal, monitor);
		return latest == null ? OptionalLong.empty() : OptionalLong.of(latest.workUnits());
	}

	/** Read-only view of a durable incremental attempt. Last observed execution is a lower bound. */
	public record IncrementalStatus(long lastObservedExecutedThrough, long recoverableThrough,
			long observedRedoUnits, boolean workMayBeInFlight, String phase, String observation,
			Long publisherPid, Long observedAtEpochMillis) {}

	/**
	 * Validate the recoverable frontier and look for one further worker boundary. This method
	 * accesses only checkpoint files. It can observe a publisher concurrently with commit.
	 */
	public static IncrementalStatus incrementalStatus(Path base, Path attempt, TaskMonitor monitor)
			throws Exception {
		var stored = readManifest(base);
		Manifest source = stored.value();
		String baseHash = HexFormat.of().formatHex(
			HostedQueryJournal.newDigest().digest(stored.bytes()));
		verifyCopy(base, null, QUERIES, source.functionJournal(), MAX_JOURNAL, monitor);
		var journal = readJournal(base.resolve(QUERIES));
		if (journal.count() != source.functionCount()) {
			throw new IOException("Invalid compact callback journal count");
		}
		var latest = HostedIncrementalCheckpoint.recover(attempt, baseHash, source.progress(), journal,
			monitor);
		long firstWork = source.progress().workUnits() + 1;
		long recoverable = latest == null ? firstWork - 1 : latest.workUnits();
		long rules = latest == null ? source.progress().ruleAttempts() : latest.ruleAttempts();
		long removals = latest == null ? source.progress().earlyRemovals() : latest.earlyRemovals();
		String phase = latest == null ? source.progress().phase() : latest.phase();
		String observedKind = "committed";
		Long pid = null;
		Long timestamp = null;
		// A directory entry can be visible for a moment before the writer forces its parent.
		// The publisher's prior count is the conservative bound while it reports that window.
		var live = HostedIncrementalCheckpoint.readObservation(attempt);
		if (live != null && live.executedThrough() == recoverable &&
			"publishing".equals(live.stage()) &&
			ProcessHandle.of(live.publisherPid()).filter(ProcessHandle::isAlive).isPresent()) {
			recoverable = live.recoverableThrough();
		}
		long executed = recoverable;
		try {
			String uncommitted = HostedIncrementalCheckpoint.uncommittedPhase(attempt,
				source.nativeImage(), firstWork, recoverable, rules, removals);
			if (uncommitted != null) {
				executed++;
				phase = uncommitted;
				observedKind = "worker-delta-awaiting-host-commit";
			}
		}
		catch (NoSuchFileException e) {
			// The publisher may retire an attempt after verifying a full successor.
		}
		if (live != null && live.executedThrough() >= recoverable &&
				live.executedThrough() <= recoverable + 1) {
			pid = live.publisherPid();
			timestamp = live.observedAtEpochMillis();
			if (live.executedThrough() > executed) {
				executed = live.executedThrough();
				phase = live.phase();
				observedKind = "host-observed-boundary";
			}
		}
		return new IncrementalStatus(executed, recoverable, executed - recoverable, true, phase,
			observedKind, pid, timestamp);
	}

	private record Materialized(long workUnits, long ruleAttempts, long earlyRemovals, String phase,
			String nativeImageSha256) {}

	/**
	 * Validate the committed incremental prefix and publish an ordinary checkpoint from it.
	 * The interrupted attempt and its compact base remain available. Returns empty when the
	 * attempt never committed a new work unit.
	 */
	public static Optional<GenerationInfo> materializeIncremental(Worker worker, Path base,
			Path incrementalDirectory, Path destination, TaskMonitor monitor) throws Exception {
		var stored = readManifest(base);
		Manifest source = stored.value();
		if (!source.conditions().worker().equals(worker.identify(monitor))) {
			throw new IOException("Incremental checkpoint worker does not match its compact base");
		}
		String baseHash = HexFormat.of().formatHex(
			HostedQueryJournal.newDigest().digest(stored.bytes()));
		Path target = destination.toAbsolutePath().normalize();
		Path deltas = incrementalDirectory.toAbsolutePath().normalize();
		if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
			throw new FileAlreadyExistsException(target.toString());
		}
		try (var staging = Scratch.create(target.getParent())) {
			for (var member : Map.of(STATE, source.nativeImage(), STARTUP, source.startupJournal(),
				QUERIES, source.functionJournal()).entrySet()) {
				verifyCopy(base, staging.folder, member.getKey(), member.getValue(),
					member.getKey().equals(STATE) ? MAX_WORKER_IMAGE : MAX_JOURNAL, monitor);
			}
			HostedQueryJournal startup = readJournal(staging.folder.resolve(STARTUP));
			HostedQueryJournal queries = readJournal(staging.folder.resolve(QUERIES));
			if (startup.count() != source.startupCount() || queries.count() != source.functionCount()) {
				throw new IOException("Invalid compact callback journal count");
			}
			var commit = HostedIncrementalCheckpoint.recover(deltas, baseHash, source.progress(), queries, monitor);
			if (commit == null) {
				return Optional.empty();
			}
			Path image = staging.folder.resolve("materialized-image");
			Path result = staging.folder.resolve("materialize.json");
			var process = new ProcessBuilder(worker.node().toString(), worker.runner().toString(),
				"--materialize-base", staging.folder.resolve(STATE).toString(), "--delta-dir",
				deltas.toString(), "--materialize-work", Long.toString(commit.workUnits()),
				"--materialize-destination", image.toString()).redirectOutput(result.toFile())
					.redirectError(ProcessBuilder.Redirect.INHERIT).start();
			try {
				long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.MINUTES.toNanos(5);
				while (!process.waitFor(250, java.util.concurrent.TimeUnit.MILLISECONDS)) {
					monitor.checkCancelled();
					if (System.nanoTime() > deadline) {
						throw new IOException("Incremental checkpoint materialization timed out");
					}
				}
				if (process.exitValue() != 0 || Files.size(result) > 4096) {
					throw new IOException("Incremental checkpoint materialization failed");
				}
			}
			finally {
				if (process.isAlive()) {
					process.destroyForcibly();
					process.waitFor();
				}
			}
			Materialized nativeState;
			try {
				nativeState = JSON.fromJson(Files.readString(result), Materialized.class);
			}
			catch (JsonParseException e) {
				throw new IOException("Invalid materialized worker receipt", e);
			}
			if (nativeState == null || nativeState.workUnits() != commit.workUnits() ||
				nativeState.ruleAttempts() != commit.ruleAttempts() ||
				nativeState.earlyRemovals() != commit.earlyRemovals() ||
				!commit.phase().equals(nativeState.phase()) ||
				!checkedCopy(image, null, MAX_WORKER_IMAGE, monitor).equals(nativeState.nativeImageSha256())) {
				throw new IOException("Materialized worker state differs from the committed delta");
			}
			WorkerProgress old = source.progress();
			int budget = Math.toIntExact(commit.workUnits() - old.workUnits());
			var progress = new WorkerProgress(1, "suspended", commit.phase(),
				commit.ruleAttempts(), old.ruleAttempts(), commit.ruleAttempts() - old.ruleAttempts(),
				commit.workUnits(), old.workUnits(), budget, commit.earlyRemovals(),
				old.earlyRemovals(), commit.earlyRemovals() - old.earlyRemovals());
			progress.verify(true, CutMode.NATIVE_WORK_UNITS, budget, old);
			publish(target, staging.folder, image.getFileName().toString(), source.conditions(),
				startup, queries, baseHash, CutMode.NATIVE_WORK_UNITS, budget, progress, monitor);
			return Optional.of(inspect(target, monitor));
		}
	}

	private record StoredManifest(Manifest value, byte[] bytes) {}

	private static StoredManifest readManifest(Path checkpoint) throws IOException {
		Path marker = checkpoint.resolve(MANIFEST);
		if (!Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS) || Files.size(marker) > 65536) {
			throw new IOException("Hosted checkpoint has no complete manifest");
		}
		Manifest expected;
		JsonObject parsedManifest;
		byte[] manifest;
		try (var stream = Files.newInputStream(marker, LinkOption.NOFOLLOW_LINKS)) {
			manifest = stream.readNBytes(65537);
			if (manifest.length > 65536) {
				throw new IOException("Invalid hosted checkpoint manifest size");
			}
			parsedManifest = JsonParser.parseString(
				new String(manifest, java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
			expected = JSON.fromJson(parsedManifest, Manifest.class);
		}
		catch (JsonParseException | IllegalStateException | UnsupportedOperationException e) {
			throw new IOException("Invalid hosted checkpoint manifest", e);
		}
		if (expected == null || expected.version() != VERSION || expected.conditions() == null ||
			expected.conditions().program() == null || expected.conditions().function() == null ||
			expected.conditions().worker() == null || expected.startupCount() < 0 ||
			expected.functionCount() < 0 || expected.conditions().configuration() == null) {
			throw new IOException("Hosted checkpoint belongs to a different program or schema");
		}
		CutMode savedMode = validateCutMetadata(expected.requestedCutMode(), expected.requestedBudget(),
			expected.requestedCutInsideEarlyRemoval());
		WorkerProgress prior = WorkerProgress.parse(parsedManifest.get("progress"));
		prior.verifyBoundary(true, savedMode, expected.requestedBudget());
		return new StoredManifest(expected, manifest);
	}

	/** A committed generation with its member digests, journal counts, and native progress verified. */
	public record GenerationInfo(String function, FrozenProgramView.Identity program,
			String manifestSha256, String predecessorSha256, WorkerProgress progress) {}

	public static GenerationInfo inspect(Path checkpoint, TaskMonitor monitor) throws Exception {
		var stored = readManifest(checkpoint);
		Manifest m = stored.value();
		verifyCopy(checkpoint, null, STATE, m.nativeImage(), MAX_WORKER_IMAGE, monitor);
		verifyCopy(checkpoint, null, STARTUP, m.startupJournal(), MAX_JOURNAL, monitor);
		verifyCopy(checkpoint, null, QUERIES, m.functionJournal(), MAX_JOURNAL, monitor);
		if (readJournal(checkpoint.resolve(STARTUP)).count() != m.startupCount() ||
				readJournal(checkpoint.resolve(QUERIES)).count() != m.functionCount()) {
			throw new IOException("Hosted callback counts differ from the saved generation");
		}
		return new GenerationInfo(m.conditions().function(), m.conditions().program(),
			HexFormat.of().formatHex(HostedQueryJournal.newDigest().digest(stored.bytes())),
			m.predecessorManifest(), m.progress());
	}

	private static Outcome continueFrom(FrozenProgramView view, DecompileOptions options,
			Worker worker, Path checkpoint, Path destination, Path deltas, int additionalBudget,
			boolean captureJournal, int timeoutSecs, TaskMonitor monitor, boolean bridgeResult)
			throws Exception {
		checkTimeout(timeoutSecs);
		var stored = readManifest(checkpoint);
		Manifest expected = stored.value();
		if (!view.identity().equals(expected.conditions().program())) {
			throw new IOException("Hosted checkpoint belongs to a different program");
		}
		WorkerProgress prior = expected.progress();
		var engine = new DecompInterface();
		engine.prepareHosted(view.program(), options, bridgeResult);
		Function function = function(view, expected.conditions().function());
		if (!expected.conditions().equals(conditions(view, function, worker, options, engine, monitor))) {
			throw new IOException("Hosted checkpoint configuration or worker does not match");
		}
		try (var scratch = Scratch.create(destination == null ? null : destination.getParent())) {
			verifyCopy(checkpoint, scratch.folder, STATE, expected.nativeImage(), MAX_WORKER_IMAGE,
				monitor);
			verifyCopy(checkpoint, scratch.folder, STARTUP, expected.startupJournal(), MAX_JOURNAL,
				monitor);
			verifyCopy(checkpoint, scratch.folder, QUERIES, expected.functionJournal(), MAX_JOURNAL,
				monitor);
			HostedQueryJournal startup = readJournal(scratch.folder.resolve(STARTUP));
			HostedQueryJournal queries = readJournal(scratch.folder.resolve(QUERIES));
			if (startup.count() != expected.startupCount() || queries.count() != expected.functionCount()) {
				throw new IOException("Hosted callback journal does not match the checkpoint");
			}
			Path image = scratch.folder.resolve(STATE);
			boolean advance = destination != null;
			String nextImage = "next-native-image";
			Path status = scratch.folder.resolve(WORKER_STATUS);
			List<String> command = advance
					? worker.advance(image, scratch.folder.resolve(nextImage), status, additionalBudget)
					: worker.resume(image, status);
			if (deltas != null) {
				command = new ArrayList<>(command);
				command.add("--delta-dir");
				command.add(deltas.toString());
			}
			Outcome outcome;
			try (var recorder = deltas == null ? null : new HostedIncrementalCheckpoint(deltas,
				HexFormat.of().formatHex(HostedQueryJournal.newDigest().digest(stored.bytes())),
				prior, queries.count(), monitor)) {
				outcome = engine.runHosted(function, command, startup, queries, true, advance, captureJournal,
					timeoutSecs, monitor, recorder, bridgeResult);
			}
			WorkerProgress progress = WorkerProgress.read(status);
			progress.verify(outcome.suspended(), worker.cutMode(), additionalBudget, prior);
			if (outcome.suspended()) {
				if (!expected.conditions().worker().equals(worker.identify(monitor))) {
					throw new IOException("Hosted worker changed during checkpoint advancement");
				}
				String predecessor = HexFormat.of().formatHex(
					HostedQueryJournal.newDigest().digest(stored.bytes()));
				publish(destination, scratch.folder, nextImage, expected.conditions(), startup, queries,
					predecessor, worker.cutMode(), additionalBudget, progress, monitor);
			}
			return outcome.withProgress(progress, captureJournal ? queries.sha256() : null);
		}
	}

	static Conditions conditions(FrozenProgramView view, String entry, Worker worker,
			DecompileOptions options, boolean bridgeResult, TaskMonitor monitor)
			throws Exception {
		var engine = new DecompInterface();
		engine.prepareHosted(view.program(), options, bridgeResult);
		return conditions(view, function(view, entry), worker, options, engine, monitor);
	}

	static Conditions conditions(FrozenProgramView view, Function function, Worker worker,
			DecompileOptions options, DecompInterface engine, TaskMonitor monitor) throws Exception {
		var digest = HostedQueryJournal.newDigest();
		var registration = engine.registration();
		var encoded = new XmlEncode();
		options.encode(encoded, engine);
		var language = (SleighLanguage) view.program().getLanguage();
		try (var data = new DataOutputStream(
			new java.security.DigestOutputStream(OutputStream.nullOutputStream(), digest))) {
			// Frame strings unambiguously without writeUTF's 64 KiB limit.
			for (String value : List.of(registration.processor(), registration.compiler(),
				registration.translator(), registration.coreTypes(), encoded.toString(),
				Boolean.toString(engine.isJumpLoadsEnabled()),
				Integer.toString(options.getMaxPayloadMBytes()), System.getProperty("java.runtime.version"),
				System.getProperty("os.name"), System.getProperty("os.arch"),
				Locale.getDefault().toLanguageTag(), TimeZone.getDefault().getID(),
				java.nio.charset.Charset.defaultCharset().name())) {
				byte[] bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
				data.writeInt(bytes.length);
				data.write(bytes);
			}
			try (var in = language.getLanguageDescription().getLanguageFile().getSlaFile()
					.getInputStream()) {
				in.transferTo(data);
			}
			for (Class<?> part : List.of(HostedDecompilerSession.class, DecompInterface.class,
				DecompileProcess.class, DecompileCallback.class, PcodeDataTypeManager.class,
				SleighLanguage.class, ProgramDB.class)) {
				data.writeUTF(part.getName());
				try (var in = part.getResourceAsStream(part.getSimpleName() + ".class")) {
					if (in == null) {
						throw new IOException("Cannot identify host class " + part.getName());
					}
					byte[] bytes = in.readAllBytes();
					data.writeInt(bytes.length);
					data.write(bytes);
				}
			}
		}
		return new Conditions(view.identity(), function.getEntryPoint().toString(true),
			worker.identify(monitor), HexFormat.of().formatHex(digest.digest()));
	}

	private static Function function(FrozenProgramView view, String entry) throws IOException {
		if (entry == null) {
			throw new IOException("Missing hosted function address");
		}
		var program = view.program();
		var address = program.getAddressFactory().getAddress(entry);
		var function = address == null ? null : program.getFunctionManager().getFunctionAt(address);
		if (function == null) {
			throw new IOException("No function at the hosted checkpoint address " + entry);
		}
		return function;
	}

	static CutMode validateCutMetadata(String name, int budget, boolean insideEarlyRemoval)
			throws IOException {
		if (name == null && budget == 0) {
			// The earlier generation format only persisted the in-rule boolean.
			return insideEarlyRemoval ? CutMode.INSIDE_EARLY_REMOVAL : CutMode.SETTLED_RULES;
		}
		CutMode mode;
		try {
			mode = CutMode.valueOf(Objects.requireNonNull(name));
		}
		catch (IllegalArgumentException | NullPointerException e) {
			throw new IOException("Unknown hosted checkpoint cut mode", e);
		}
		if (budget <= 0 || insideEarlyRemoval != (mode == CutMode.INSIDE_EARLY_REMOVAL)) {
			throw new IOException("Invalid hosted checkpoint cut budget or mode");
		}
		return mode;
	}

	private static void checkTimeout(int seconds) {
		if (seconds < 0 || seconds > Integer.MAX_VALUE / 1000) {
			throw new IllegalArgumentException("Invalid hosted command timeout");
		}
	}

	private static void publish(Path destination, Path scratch, String nativeMember,
			Conditions conditions, HostedQueryJournal startup, HostedQueryJournal queries,
			String predecessor, CutMode mode, int budget, WorkerProgress progress, TaskMonitor monitor)
			throws Exception {
		Path image = scratch.resolve(nativeMember);
		Path startupPath = scratch.resolve("pending-" + STARTUP);
		Path queryPath = scratch.resolve("pending-" + QUERIES);
		writeJournal(startupPath, startup);
		writeJournal(queryPath, queries);
		var manifest = new Manifest(VERSION, conditions, checkedCopy(image, null, MAX_WORKER_IMAGE, monitor),
			checkedCopy(startupPath, null, MAX_JOURNAL, monitor),
			checkedCopy(queryPath, null, MAX_JOURNAL, monitor), startup.count(), queries.count(),
			predecessor, mode == CutMode.INSIDE_EARLY_REMOVAL, mode.name(), budget, progress);
		Path marker = scratch.resolve(MANIFEST);
		Files.writeString(marker, JSON.toJson(manifest) + "\n", StandardOpenOption.CREATE_NEW);
		for (Path part : List.of(image, startupPath, queryPath, marker)) {
			try (var file = FileChannel.open(part, StandardOpenOption.WRITE)) {
				file.force(true);
			}
		}
		monitor.checkCancelled();
		// Exclusive directory creation and final marker ensure an interrupted publish is never
		// accepted as a checkpoint. Keep any earlier published generation separate.
		privateDirectory(destination);
		Files.createLink(destination.resolve(STATE), image);
		Files.createLink(destination.resolve(STARTUP), startupPath);
		Files.createLink(destination.resolve(QUERIES), queryPath);
		Files.createLink(destination.resolve(MANIFEST), marker);
		for (Path folder : List.of(destination, destination.getParent())) {
			try (var directory = FileChannel.open(folder, StandardOpenOption.READ)) {
				directory.force(true);
			}
		}
	}

	private static void writeJournal(Path path, HostedQueryJournal journal) throws IOException {
		try (var output = new BufferedOutputStream(Files.newOutputStream(path,
			StandardOpenOption.CREATE_NEW))) {
			journal.save(output);
		}
	}

	private static HostedQueryJournal readJournal(Path path) throws IOException {
		try (var input = new BufferedInputStream(Files.newInputStream(path))) {
			return HostedQueryJournal.load(input);
		}
	}

	private static void verifyCopy(Path from, Path to, String member, String expected, int limit,
			TaskMonitor monitor) throws Exception {
		if (expected == null || !expected.equals(
			checkedCopy(from.resolve(member), to == null ? null : to.resolve(member), limit, monitor))) {
			throw new IOException("Unverified hosted checkpoint member " + member);
		}
	}

	private static String checkedCopy(Path file, Path destination, int limit, TaskMonitor monitor)
			throws Exception {
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
			throw new IOException("Expected a regular hosted worker file " + file);
		}
		var digest = HostedQueryJournal.newDigest();
		try (var input = new DigestInputStream(
			new BufferedInputStream(Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)), digest);
				var output = destination == null ? OutputStream.nullOutputStream() :
					new BufferedOutputStream(Files.newOutputStream(destination, StandardOpenOption.CREATE_NEW))) {
			byte[] buffer = new byte[65536];
			int size = 0;
			for (int n; (n = input.read(buffer)) != -1;) {
				monitor.checkCancelled();
				if (size > limit - n) {
					throw new IOException("Hosted worker file exceeds its size limit");
				}
				size += n;
				output.write(buffer, 0, n);
			}
			if (size == 0) {
				throw new IOException("Empty hosted worker file " + file);
			}
		}
		return HexFormat.of().formatHex(digest.digest());
	}

	private static void privateDirectory(Path destination) throws IOException {
		if (destination.getFileSystem().supportedFileAttributeViews().contains("posix")) {
			Files.createDirectory(destination, PosixFilePermissions.asFileAttribute(
				PosixFilePermissions.fromString("rwx------")));
		}
		else {
			Files.createDirectory(destination);
		}
	}

	private record Scratch(Path folder) implements AutoCloseable {
		static Scratch create(Path parent) throws IOException {
			return new Scratch(parent == null ? Files.createTempDirectory("ghidra-hosted-") :
				Files.createTempDirectory(parent, ".ghidra-hosted-"));
		}

		@Override
		public void close() throws IOException {
			try (var entries = Files.walk(folder)) {
				for (var entry : entries.sorted(Comparator.reverseOrder()).toList()) {
					Files.delete(entry);
				}
			}
		}
	}
}
