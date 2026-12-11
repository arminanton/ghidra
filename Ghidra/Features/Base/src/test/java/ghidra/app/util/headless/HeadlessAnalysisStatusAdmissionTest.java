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
package ghidra.app.util.headless;

import static org.junit.Assert.*;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.util.exception.InvalidInputException;

public class HeadlessAnalysisStatusAdmissionTest {

	@Rule
	public TemporaryFolder temporaryFolder = new TemporaryFolder();

	@Test
	public void collidingStatusPathWithImportAndOtherTargetsIsRejectedBeforeOpeningWriter()
			throws Exception {
		Path root = temporaryFolder.getRoot().toPath();
		Path projectDir = root.resolve("projects");
		Files.createDirectories(projectDir);
		Path inputFile = root.resolve("sample.bin");
		byte[] originalBytes = "UNCHANGED_BINARY_PAYLOAD".getBytes(StandardCharsets.UTF_8);
		Files.write(inputFile, originalBytes);

		Path logFile = root.resolve("headless.log");
		Path scriptLogFile = root.resolve("script.log");
		Path checkpointDir = root.resolve("checkpoints");
		Path resumeGen = checkpointDir.resolve("checkpoint-1");
		Files.createDirectories(resumeGen);
		Path okStatus = root.resolve("status.json");

		HeadlessOptions options = new HeadlessOptions();
		options.setAnalysisStatusFile(inputFile);
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));
		assertArrayEquals(originalBytes, Files.readAllBytes(inputFile));

		options.setAnalysisStatusFile(logFile);
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));

		options.setAnalysisStatusFile(scriptLogFile);
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));

		options.setAnalysisStatusFile(projectDir.resolve("ProjA.gpr"));
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));

		options.setAnalysisStatusFile(projectDir.resolve("ProjA.rep").resolve("idata").resolve("status.json"));
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));

		options.analysisCheckpointDirectory = checkpointDir;
		options.setAnalysisStatusFile(checkpointDir.resolve("status.json"));
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(),
				List.of(inputFile.toFile())));

		options.analysisCheckpointDirectory = null;
		options.resumeAnalysisCheckpoint = resumeGen;
		options.setAnalysisStatusFile(resumeGen.resolve("target.bin.gzf"));
		assertThrows(InvalidInputException.class,
			() -> AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(),
				"ProjA", logFile.toFile(), scriptLogFile.toFile(), null));

		// Disjoint status path inside projectDir succeeds and leaves input intact
		options.setAnalysisStatusFile(okStatus);
		AnalyzeHeadless.validateAnalysisStatusPath(options, projectDir.toString(), "ProjA",
			logFile.toFile(), scriptLogFile.toFile(), List.of(inputFile.toFile()));
		assertFalse(Files.exists(okStatus));
		assertArrayEquals(originalBytes, Files.readAllBytes(inputFile));
	}
}
