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

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.util.*;
import java.util.function.Consumer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/** Owns one function's frozen database, native work checkpoints and completion receipt. */
public final class DurableHostedFunction {
	private static final Gson JSON = new GsonBuilder().setPrettyPrinting().create();

	private record Job(int version, String entry, String packedFile, FrozenProgramView.Identity program) {}
	record Completion(String entry, String frozenProgram, String cSha256,
			HostedDecompilerSession.WorkerProgress progress, String documentSha256, String callbacksSha256,
			String message, HostedDecompilerSession.WorkerIdentity worker, String configuration) {}

	private final ProgramDB source;
	private final TaskMonitor monitor;
	private final Consumer<String> log;
	private final Consumer<String> warnings;

	private DurableHostedFunction(ProgramDB source, TaskMonitor monitor, Consumer<String> log,
			Consumer<String> warnings) {
		this.source = source;
		this.monitor = monitor;
		this.log = log;
		this.warnings = warnings;
	}

	/**
	 * Open the one immutable database shared by all hosted function jobs for this explicit
	 * committed database revision. The caller owns the private path and its revision binding. Serialize the initial
	 * publication for each root with the caller's existing ownership lease. All
	 * callers sharing a root must use the same saved program revision.
	 */
	public static Analysis openAnalysis(Program program, Path root, Path node, Path runner,
			Path module, TaskMonitor monitor) throws Exception {
		root = root.toAbsolutePath().normalize();
		createPrivateDirectory(root);
		var owner = new DurableHostedFunction((ProgramDB) program, monitor, m -> {}, m -> {});
		Path manifest = root.resolve("frozen-program.json");
		FrozenProgramView.Identity identity;
		Path snapshot = root.resolve("program.gzf");
		if (Files.isRegularFile(manifest, LinkOption.NOFOLLOW_LINKS)) {
			identity = JSON.fromJson(Files.readString(manifest), FrozenProgramView.Identity.class);
		}
		else {
			// This revision is written under REA's single-owner lease. A capture with no
			// published identity was interrupted before it became available to any job.
			Files.deleteIfExists(snapshot);
			identity = FrozenProgramView.capture(owner.source, snapshot, monitor);
			owner.publish(root, manifest, JSON.toJson(identity) + "\n");
		}
		var worker = new HostedDecompilerSession.Worker(node, runner, module,
			HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS);
		return new Analysis(owner, worker, FrozenProgramView.open(snapshot, identity, monitor));
	}

	/** One verified frozen database and its restricted set of function jobs. */
	public static final class Analysis implements AutoCloseable {
		private final DurableHostedFunction owner;
		private final HostedDecompilerSession.Worker worker;
		private final FrozenProgramView view;

		private Analysis(DurableHostedFunction owner, HostedDecompilerSession.Worker worker,
				FrozenProgramView view) {
			this.owner = owner;
			this.worker = worker;
			this.view = view;
		}

		/** Complete or resume one function, decoding the output against the caller's Program. */
		public DecompileResults decompile(Function function, DecompileOptions options, Path job,
				int budget, int timeoutSecs) throws Exception {
			if (function.getProgram() != owner.source) {
				throw new IllegalArgumentException("Function belongs to another Program");
			}
			return owner.execute(job, function.getEntryPoint().toString(true), options, worker,
				budget, timeoutSecs, true, false, view);
		}

		@Override
		public void close() throws IOException {
			view.close();
		}
	}

	/** Execute the headless script workflow, with C output and a completion receipt. */
	public static void run(ProgramDB source, Path job, String entry,
			HostedDecompilerSession.Worker worker, int budget, boolean durable, boolean once,
			TaskMonitor monitor, Consumer<String> log, Consumer<String> warnings) throws Exception {
		new DurableHostedFunction(source, monitor, log, warnings)
			.execute(job, entry, null, worker, budget, 0, durable, once, null);
	}

	private DecompileResults execute(Path job, String entry, DecompileOptions requested,
			HostedDecompilerSession.Worker worker, int budget, int timeoutSecs, boolean durable,
			boolean once, FrozenProgramView sharedView) throws Exception {
		boolean fullResult = sharedView != null;
		if (budget < 1 || timeoutSecs < 0 ||
			(durable && worker.cutMode() != HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS)) {
			throw new IllegalArgumentException("Invalid hosted function work budget or timeout");
		}
		job = job.toAbsolutePath().normalize();
		createPrivateDirectory(job);
		try (var channel = FileChannel.open(job.resolve("owner.lock"), StandardOpenOption.CREATE,
				StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS); var lock = channel.tryLock()) {
			if (lock == null) {
				throw new IOException("Another writer is using the session");
			}
			Job request = fullResult
				? new Job(1, entry, null, sharedView.identity())
				: loadOrFreeze(job, entry);
			if (fullResult) {
				publish(job, job.resolve("session.json"), JSON.toJson(request) + "\n");
			}
			Path output = job.resolve("result.c");
			Path complete = job.resolve("completed.json");
			Path document = job.resolve("result.packed");
			Path callbacks = job.resolve("result.callbacks");
			try (var ownedView = fullResult ? null :
					FrozenProgramView.open(job.resolve(request.packedFile()), request.program(), monitor)) {
				var view = fullResult ? sharedView : ownedView;
				var options = requested == null ? new DecompileOptions() : requested;
				if (requested == null) {
					options.grabFromProgram(view.program());
				}
				var expectedConditions = HostedDecompilerSession.conditions(view, request.entry(),
					worker, options, fullResult, monitor);
				if (Files.isRegularFile(complete, LinkOption.NOFOLLOW_LINKS)) {
					Completion done = JSON.fromJson(Files.readString(complete), Completion.class);
					if (done == null || !request.entry().equals(done.entry()) ||
						!request.program().packedSha256().equals(done.frozenProgram()) ||
						!done.cSha256().equals(digest(output)) ||
						!verifyCompletedConditions(expectedConditions, done)) {
						throw new IOException("Completed session does not match its output");
					}
					log.accept("Already complete: " + output);
					if (!fullResult) {
						return null;
					}
					if (!Objects.equals(done.documentSha256(), digest(document)) ||
						!Objects.equals(done.callbacksSha256(), digest(callbacks))) {
						throw new IOException("Completed session does not match its packed response");
					}
					var decoded = decode(entry, requested, document, callbacks, done.message());
					retireCompletedNativeState(job);
					return decoded;
				}
				long started = System.nanoTime();
				String canonicalEntry = view.program().getAddressFactory().getAddress(request.entry()).toString(true);
				List<Path> generations = generations(job);
				Path prior = latestValid(generations, request.program(), canonicalEntry);
				long index = generations.isEmpty() ? 0 : sequence(generations.getFirst());
				do {
					monitor.checkCancelled();
					int remaining = remainingSeconds(started, timeoutSecs);
					if (++index > 9999999999L) {
						throw new IOException("Session generation limit reached");
					}
					Path next = job.resolve(String.format(Locale.ROOT, "g-%010d-%s", index, UUID.randomUUID()));
					if (durable && prior != null) {
						var recovered = recoverDeltas(job, worker, prior, next);
						if (recovered) {
							prior = next;
							if (once) {
								return null;
							}
							continue;
						}
					}
					HostedDecompilerSession.Outcome outcome;
					Path attempt = null;
					if (prior == null) {
						// Commit the compact base at the earliest supported work boundary.
						outcome = HostedDecompilerSession.start(view, request.entry(), options, worker,
							durable ? 1 : budget, next, remaining, monitor, fullResult);
					}
					else if (durable) {
						attempt = job.resolve("i-" + prior.getFileName() + "-" + UUID.randomUUID());
						outcome = HostedDecompilerSession.advanceIncrementally(view, options, worker,
							prior, attempt, next, budget, remaining, monitor, fullResult);
					}
					else {
						outcome = HostedDecompilerSession.advance(view, options, worker, prior, next,
							budget, remaining, monitor);
					}
					if (outcome.suspended()) {
						if (attempt != null) {
							HostedDecompilerSession.inspect(next, monitor);
							retireAttempt(attempt, prior);
						}
						log.accept("Published " + next + " at " + outcome.progress().phase() + " (" +
							outcome.progress().ruleAttempts() + " completed rules, " +
							outcome.progress().workUnits() + " work units)");
						// advance() actually restored prior before computing this successor.
						// Keep both; older committed generations can now be retired.
						if (prior != null) {
							try {
								prunePredecessor(job, prior);
							}
							catch (IOException e) {
								warnings.accept("Generation is committed; cleanup deferred: " + e.getMessage());
							}
						}
						prior = next;
					}
					else {
						DecompileResults results = outcome.results();
						if (results == null || !results.decompileCompleted() ||
							results.getDecompiledFunction() == null) {
							throw new IOException("No completed decompilation");
						}
						publish(job, output, results.getDecompiledFunction().getC());
						String documentHash = null;
						String callbacksHash = null;
						String message = null;
						if (fullResult) {
							publishResult(job, document, outcome.document());
							publishResult(job, callbacks, outcome.callbacks());
							documentHash = digest(document);
							callbacksHash = digest(callbacks);
							message = results.getErrorMessage();
						}
						var decoded = fullResult ? decode(entry, requested, document, callbacks, message) : null;
						if (decoded != null && !results.getDecompiledFunction().getC()
								.equals(decoded.getDecompiledFunction().getC())) {
							throw new IOException("The active Program did not decode the frozen C result");
						}
						publish(job, complete, JSON.toJson(new Completion(request.entry(),
							request.program().packedSha256(), digest(output), outcome.progress(),
							documentHash, callbacksHash, message,
							expectedConditions.worker(),
							expectedConditions.configuration())) + "\n");
						if (attempt != null) {
							retireAttempt(attempt, prior);
						}
						log.accept("Completed: " + output);
						if (fullResult) {
							retireCompletedNativeState(job);
						}
						return decoded;
					}
				}
				while (!once);
			}
		}
		return null;
	}


	private static boolean verifyCompletedConditions(
			HostedDecompilerSession.Conditions expected, Completion done) {
		return done.worker() != null && done.configuration() != null &&
			expected.worker().equals(done.worker()) &&
			expected.configuration().equals(done.configuration());
	}

	private static void createPrivateDirectory(Path directory) throws IOException {
		if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
			if (directory.getFileSystem().supportedFileAttributeViews().contains("posix")) {
				Files.createDirectory(directory,
					PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
			}
			else {
				Files.createDirectory(directory);
			}
		}
		if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
			throw new IOException("Session path must be a private local directory");
		}
	}

	private void retireCompletedNativeState(Path job) {
		try {
			for (Path generation : generations(job)) {
				Path marker = generation.resolve("committed.json");
				if (Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS)) {
					String hash = digest(marker);
					try (var entries = Files.list(job)) {
						String prefix = "i-" + generation.getFileName() + "-";
						for (Path attempt : entries.filter(p -> p.getFileName().toString()
								.startsWith(prefix)).toList()) {
							removeOwnedAttempt(attempt, hash);
						}
					}
				}
				deleteKnownGeneration(generation);
			}
		}
		catch (Exception e) {
			warnings.accept("Function result is committed; native checkpoint cleanup deferred: " + e.getMessage());
		}
	}

	private static int remainingSeconds(long started, int timeoutSecs) throws IOException {
		if (timeoutSecs == 0) {
			return 0;
		}
		long elapsed = (System.nanoTime() - started) / 1_000_000_000L;
		if (elapsed >= timeoutSecs) {
			throw new java.net.SocketTimeoutException("Hosted decompilation timed out");
		}
		return timeoutSecs - (int) elapsed;
	}

	private Function resolveFunction(String entry) {
		var address = source.getAddressFactory().getAddress(entry);
		return address == null ? null : source.getFunctionManager().getFunctionAt(address);
	}

	private DecompileResults decode(String entry, DecompileOptions options, Path document,
			Path callbacks, String message) throws Exception {
		var engine = new DecompInterface();
		engine.prepareHosted(source, options, true);
		try (var input = Files.newInputStream(callbacks, LinkOption.NOFOLLOW_LINKS)) {
			return engine.decodeHostedDocument(resolveFunction(entry), document,
				HostedQueryJournal.load(input), message);
		}
	}

	private void publishResult(Path root, Path destination, byte[] value) throws IOException {
		Path tmp = Files.createTempFile(root, ".publish-", ".tmp");
		try {
			Files.write(tmp, value);
			if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
				if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS) ||
					Files.mismatch(destination, tmp) != -1) {
					throw new IOException("Existing output differs: " + destination);
				}
				return;
			}
			forceAndLink(root, destination, tmp);
		}
		finally {
			Files.deleteIfExists(tmp);
		}
	}

	private static void forceAndLink(Path root, Path destination, Path tmp) throws IOException {
		try (var file = FileChannel.open(tmp, StandardOpenOption.WRITE)) {
			file.force(true);
		}
		Files.createLink(destination, tmp);
		try (var parent = FileChannel.open(root, StandardOpenOption.READ)) {
			parent.force(true);
		}
	}

	private boolean recoverDeltas(Path job, HostedDecompilerSession.Worker worker, Path base,
			Path destination) throws Exception {
		String attemptPrefix = "i-" + base.getFileName() + "-";
		List<Path> attempts;
		try (var entries = Files.list(job)) {
			attempts = entries.filter(p -> p.getFileName().toString().startsWith(attemptPrefix) &&
				Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)).toList();
		}
		Path best = null;
		long frontier = -1;
		for (Path attempt : attempts) {
			if (!Files.isRegularFile(attempt.resolve("base.sha256"), LinkOption.NOFOLLOW_LINKS)) {
				continue; // Interrupted before initialization.
			}
			try {
				long work = HostedDecompilerSession.inspectIncremental(base, attempt, monitor).orElse(-1);
				if (work > frontier) {
					frontier = work;
					best = attempt;
				}
			}
			catch (IOException e) {
				warnings.accept("Skipping invalid incremental attempt " + attempt + ": " + e.getMessage());
			}
		}
		if (best == null) {
			return false;
		}
		var recovered = HostedDecompilerSession.materializeIncremental(worker, base, best,
			destination, monitor).orElseThrow(() -> new IOException("Incremental frontier disappeared"));
		if (recovered.progress().workUnits() != frontier) {
			throw new IOException("Restored incremental frontier changed during recovery");
		}
		for (Path attempt : attempts) {
			retireAttempt(attempt, base);
		}
		log.accept("Recovered durable work through " + frontier + " into " + destination);
		return true;
	}

	private void retireAttempt(Path attempt, Path base) {
		try {
			removeOwnedAttempt(attempt, digest(base.resolve("committed.json")));
		}
		catch (Exception e) {
			warnings.accept("New state is durable; incremental cleanup deferred: " + e.getMessage());
		}
	}

	private void removeOwnedAttempt(Path attempt, String baseHash) throws IOException {
		Path binding = attempt.resolve("base.sha256");
		if (!Files.isDirectory(attempt, LinkOption.NOFOLLOW_LINKS) ||
				!Files.isRegularFile(binding, LinkOption.NOFOLLOW_LINKS) ||
				Files.size(binding) != 64 || !baseHash.equals(Files.readString(binding))) {
			return;
		}
		List<Path> members;
		try (var list = Files.list(attempt)) {
			members = list.toList();
		}
		for (Path file : members) {
			String name = file.getFileName().toString();
			if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) ||
				(!name.equals("base.sha256") && !name.equals("callback-suffix") &&
					!name.equals("live-progress.json") &&
					!name.matches("delta-[0-9]+\\.bin") && !name.matches("commit-[0-9]{10}\\.json") &&
					!name.matches("\\.hosted-(?:live-)?[0-9]+\\.pending"))) {
				return;
			}
		}
		for (Path file : members) {
			if (!file.equals(binding)) {
				Files.delete(file);
			}
		}
		Files.delete(binding);
		Files.delete(attempt);
	}

	private Job loadOrFreeze(Path root, String entry) throws Exception {
		Path manifest = root.resolve("session.json");
		if (Files.exists(manifest, LinkOption.NOFOLLOW_LINKS)) {
			Job saved = JSON.fromJson(Files.readString(manifest), Job.class);
			if (saved == null || saved.version() != 1 || !entry.equals(saved.entry()) ||
				!saved.packedFile().matches("program-[0-9a-f-]{36}\\.gzf")) {
				throw new IOException("Function or session format mismatch");
			}
			return saved;
		}
		// An interrupted, unpublished capture must not block a new initialization.
		Path packed = root.resolve("program-" + UUID.randomUUID() + ".gzf");
		if (resolveFunction(entry) == null) {
			throw new IOException("No committed function at " + entry);
		}
		Job result = new Job(1, entry, packed.getFileName().toString(),
			FrozenProgramView.capture(source, packed, monitor));
		publish(root, manifest, JSON.toJson(result) + "\n");
		return result;
	}

	private static final Map<String, String> MEMBERS = Map.of("nativeImage", "native-image",
		"startupJournal", "startup-callbacks", "functionJournal", "function-callbacks");

	private long sequence(Path generation) {
		return Long.parseLong(generation.getFileName().toString().substring(2, 12));
	}

	private List<Path> generations(Path root) throws IOException {
		try (var entries = Files.list(root)) {
			return entries.filter(p -> p.getFileName().toString().matches("g-[0-9]{10}-[0-9a-f-]{36}"))
					.filter(p -> Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS))
					.sorted(Comparator.reverseOrder()).toList();
		}
	}

	private Path latestValid(List<Path> generations, FrozenProgramView.Identity expected, String entry)
			throws Exception {
		boolean damaged = false;
		for (Path generation : generations) {
			monitor.checkCancelled();
			Path marker = generation.resolve("committed.json");
			if (!Files.exists(marker, LinkOption.NOFOLLOW_LINKS)) {
				continue; // The publisher never committed this generation.
			}
			HostedDecompilerSession.GenerationInfo info;
			try {
				info = HostedDecompilerSession.inspect(generation, monitor);
			}
			catch (IOException e) {
				damaged = true;
				warnings.accept("Skipping damaged checkpoint " + generation.getFileName() + ": " + e.getMessage());
				continue;
			}
			if (!entry.equals(info.function()) || !expected.equals(info.program())) {
				throw new IOException("Generation belongs to a different function or database");
			}
			return generation;
		}
		if (damaged) {
			throw new IOException("No intact committed generation remains");
		}
		return null;
	}

	private void prunePredecessor(Path job, Path verifiedPredecessor) throws Exception {
		String parent = HostedDecompilerSession.inspect(verifiedPredecessor, monitor).predecessorSha256();
		if (parent == null) {
			return;
		}
		for (Path p : generations(job)) {
			if (sequence(p) >= sequence(verifiedPredecessor)) {
				continue;
			}
			Path marker = p.resolve("committed.json");
			if (!Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS) ||
					!parent.equals(digest(marker))) {
				continue;
			}
			deleteKnownGeneration(p);
		}
	}

	private static void deleteKnownGeneration(Path generation) throws IOException {
		try (var members = Files.list(generation)) {
			if (!members.allMatch(f -> (MEMBERS.containsValue(f.getFileName().toString()) ||
				f.getFileName().toString().equals("committed.json")) &&
				Files.isRegularFile(f, LinkOption.NOFOLLOW_LINKS))) {
				return;
			}
		}
		Files.deleteIfExists(generation.resolve("committed.json"));
		for (String name : MEMBERS.values()) {
			Files.deleteIfExists(generation.resolve(name));
		}
		Files.delete(generation);
	}

	private String digest(Path file) throws Exception {
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
			throw new IOException("Missing session output");
		}
		var hash = MessageDigest.getInstance("SHA-256");
		try (var in = new DigestInputStream(Files.newInputStream(file), hash)) {
			in.transferTo(java.io.OutputStream.nullOutputStream());
		}
		return HexFormat.of().formatHex(hash.digest());
	}

	private void publish(Path root, Path destination, String value) throws IOException {
		// A crash can leave result.c complete before its completion receipt appears.
		if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
			if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS) ||
				!Files.readString(destination).equals(value)) {
				throw new IOException("Existing output differs: " + destination);
			}
			return;
		}
		Path tmp = Files.createTempFile(root, ".publish-", ".tmp");
		try {
			Files.writeString(tmp, value);
			forceAndLink(root, destination, tmp);
		}
		finally {
			Files.deleteIfExists(tmp);
		}
	}
}
