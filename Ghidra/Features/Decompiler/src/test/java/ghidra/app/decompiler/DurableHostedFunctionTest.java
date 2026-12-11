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

import static org.junit.Assert.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

public class DurableHostedFunctionTest extends AbstractGenericTest {
	@Rule
	public TemporaryFolder temporary = new TemporaryFolder();

	private static final Gson JSON = new GsonBuilder().setPrettyPrinting().create();

	private record SessionManifest(int version, String entry, String packedFile,
			FrozenProgramView.Identity program) {}

	private static String sha256(byte[] data) throws Exception {
		return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
	}

	private HostedDecompilerSession.Worker createDummyWorker(Path dir, byte[] runnerBytes)
			throws Exception {
		Files.createDirectories(dir);
		Path node = Files.writeString(dir.resolve("node"), "node-v1", StandardCharsets.UTF_8);
		Path runner = Files.write(dir.resolve("runner.js"), runnerBytes);
		Path module = Files.writeString(dir.resolve("module.wasm"), "wasm-v1",
			StandardCharsets.UTF_8);
		return new HostedDecompilerSession.Worker(node, runner, module,
			HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS);
	}

	private void writeCompletedRunFixture(ProgramDB source, Path job, String entry,
			HostedDecompilerSession.Worker worker, String workerIdOverride,
			String configOverride, boolean includeWorker, boolean includeConfig) throws Exception {
		Files.createDirectories(job);
		Path tempPacked = job.resolve("temp.gzf");
		FrozenProgramView.Identity identity =
			FrozenProgramView.capture(source, tempPacked, TaskMonitor.DUMMY);
		String packedName = "program-" + identity.packedSha256().substring(0, 36) + ".gzf";
		Path packed = job.resolve(packedName);
		Files.move(tempPacked, packed);
		Files.writeString(job.resolve("session.json"),
			JSON.toJson(new SessionManifest(1, entry, packedName, identity)) + "\n");

		byte[] cBytes = "void fn_main(void) {}\n".getBytes(StandardCharsets.UTF_8);
		Files.write(job.resolve("result.c"), cBytes);

		try (var view = FrozenProgramView.open(packed, identity, TaskMonitor.DUMMY)) {
			DecompileOptions options = new DecompileOptions();
			options.grabFromProgram(view.program());
			HostedDecompilerSession.Conditions expected = HostedDecompilerSession.conditions(view,
				entry, worker, options, false, TaskMonitor.DUMMY);
			HostedDecompilerSession.WorkerIdentity workerIdentity = !includeWorker ? null
					: (workerIdOverride == null ? expected.worker()
							: new HostedDecompilerSession.WorkerIdentity(
								expected.worker().runtime(), workerIdOverride,
								expected.worker().module()));
			String configuration = !includeConfig ? null
					: (configOverride == null ? expected.configuration() : configOverride);
			var progress = new HostedDecompilerSession.WorkerProgress(1, "completed", "done",
				0, 0, 0, 1, 0, 1, 0, 0, 0);
			var completion = new DurableHostedFunction.Completion(entry, identity.packedSha256(),
				sha256(cBytes), progress, null, null, "", workerIdentity, configuration);
			Files.writeString(job.resolve("completed.json"), JSON.toJson(completion) + "\n");
		}
	}

	@Test
	public void reusesCompletedOutputWhenWorkerAndOptionsMatch() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("DurableMatch", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			Function fn = builder.createEmptyFunction("fn_main", "0x1000", 16, null);
			String entry = fn.getEntryPoint().toString(true);
			Path root = temporary.getRoot().toPath();
			Path job = root.resolve("job");
			HostedDecompilerSession.Worker worker =
				createDummyWorker(root.resolve("worker"), "runner-v1".getBytes(StandardCharsets.UTF_8));
			Files.createDirectories(root.resolve("worker"));
			writeCompletedRunFixture(source, job, entry, worker, null, null, true, true);

			List<String> logs = new ArrayList<>();
			DurableHostedFunction.run(source, job, entry, worker, 1, true, true,
				TaskMonitor.DUMMY, logs::add, logs::add);
			assertTrue(logs.stream().anyMatch(line -> line.startsWith("Already complete: ")));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void rejectsAlteredNativeOptionWhenReusingCompletedOutput() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("DurableOptionsMismatch", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			Function fn = builder.createEmptyFunction("fn_main", "0x1000", 16, null);
			String entry = fn.getEntryPoint().toString(true);
			Path root = temporary.getRoot().toPath();
			Path workerDir = root.resolve("worker");
			Files.createDirectories(workerDir);
			HostedDecompilerSession.Worker worker =
				createDummyWorker(workerDir, "runner-v1".getBytes(StandardCharsets.UTF_8));
			Path analysisRoot = root.resolve("analysis");

			try (var analysis = DurableHostedFunction.openAnalysis(source, analysisRoot,
					worker.node(), worker.runner(), worker.module(), TaskMonitor.DUMMY)) {
				Path job = root.resolve("analysis-job");
				Files.createDirectories(job);
				byte[] cBytes = "void fn_main(void) {}\n".getBytes(StandardCharsets.UTF_8);
				Files.write(job.resolve("result.c"), cBytes);

				FrozenProgramView view = FrozenProgramView.open(
					analysisRoot.resolve("program.gzf"),
					JSON.fromJson(Files.readString(analysisRoot.resolve("frozen-program.json")),
						FrozenProgramView.Identity.class),
					TaskMonitor.DUMMY);
				try {
					DecompileOptions recordedOptions = new DecompileOptions();
					recordedOptions.grabFromProgram(view.program());
					HostedDecompilerSession.Conditions expected = HostedDecompilerSession.conditions(
						view, entry, worker, recordedOptions, true, TaskMonitor.DUMMY);
					var progress = new HostedDecompilerSession.WorkerProgress(1, "completed", "done",
						0, 0, 0, 1, 0, 1, 0, 0, 0);
					var completion = new DurableHostedFunction.Completion(entry,
						expected.program().packedSha256(), sha256(cBytes), progress, null, null, "",
						expected.worker(), expected.configuration());
					Files.writeString(job.resolve("completed.json"), JSON.toJson(completion) + "\n");

					DecompileOptions alteredOptions = new DecompileOptions();
					alteredOptions.grabFromProgram(view.program());
					alteredOptions.setMaxPayloadMBytes(alteredOptions.getMaxPayloadMBytes() + 8);
					assertThrows(IOException.class,
						() -> analysis.decompile(fn, alteredOptions, job, 1, 10));
				}
				finally {
					view.close();
				}
			}
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void rejectsAlteredWorkerBytesWhenReusingCompletedOutput() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("DurableWorkerMismatch", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			Function fn = builder.createEmptyFunction("fn_main", "0x1000", 16, null);
			String entry = fn.getEntryPoint().toString(true);
			Path root = temporary.getRoot().toPath();
			Path workerDir = root.resolve("worker");
			Files.createDirectories(workerDir);
			HostedDecompilerSession.Worker originalWorker =
				createDummyWorker(workerDir, "runner-v1".getBytes(StandardCharsets.UTF_8));
			Path job = root.resolve("job");
			writeCompletedRunFixture(source, job, entry, originalWorker, null, null, true, true);

			Files.write(workerDir.resolve("runner.js"),
				"runner-v2".getBytes(StandardCharsets.UTF_8));
			HostedDecompilerSession.Worker alteredWorker = new HostedDecompilerSession.Worker(
				originalWorker.node(), originalWorker.runner(), originalWorker.module(),
				HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS);

			assertThrows(IOException.class, () -> DurableHostedFunction.run(source, job, entry,
				alteredWorker, 1, true, true, TaskMonitor.DUMMY, msg -> {}, msg -> {}));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void rejectsLegacyCompletedReceiptWithoutWorkerOrConfiguration() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("DurableLegacyMismatch", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			Function fn = builder.createEmptyFunction("fn_main", "0x1000", 16, null);
			String entry = fn.getEntryPoint().toString(true);
			Path root = temporary.getRoot().toPath();
			Path workerDir = root.resolve("worker");
			Files.createDirectories(workerDir);
			HostedDecompilerSession.Worker worker =
				createDummyWorker(workerDir, "runner-v1".getBytes(StandardCharsets.UTF_8));

			Path missingWorkerJob = root.resolve("job-no-worker");
			writeCompletedRunFixture(source, missingWorkerJob, entry, worker, null, null, false,
				true);
			assertThrows(IOException.class, () -> DurableHostedFunction.run(source,
				missingWorkerJob, entry, worker, 1, true, true, TaskMonitor.DUMMY,
				msg -> {}, msg -> {}));

			Path missingConfigJob = root.resolve("job-no-config");
			writeCompletedRunFixture(source, missingConfigJob, entry, worker, null, null, true,
				false);
			assertThrows(IOException.class, () -> DurableHostedFunction.run(source,
				missingConfigJob, entry, worker, 1, true, true, TaskMonitor.DUMMY,
				msg -> {}, msg -> {}));
		}
		finally {
			builder.dispose();
		}
	}
}
