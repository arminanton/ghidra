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
package ghidra.app.plugin.core.analysis;

import static org.junit.Assert.*;

import java.io.IOException;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.util.importer.MessageLog;
import java.util.Set;

import ghidra.app.util.opinion.MachoLoader;
import ghidra.app.util.sourcelanguage.SwiftSourceLanguage;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class SwiftTypeMetadataAnalyzerCheckpointTest extends AbstractGenericTest {

	private ProgramDB buildPartialSwiftProgram(ProgramBuilder builder) throws Exception {
		ProgramDB program = builder.getProgram();
		builder.withTransaction(() -> {
			program.setExecutableFormat(MachoLoader.MACH_O_NAME);
			program.setSourceLanguageIDs(Set.of(SwiftSourceLanguage.SWIFT_ID));
		});
		// Truncated __swift5_entry triggers per-record IOException logged by SwiftTypeMetadata
		// while SwiftTypeMetadataAnalyzer still completes best-effort markup.
		builder.createMemory("__swift5_entry", "0x1000", 1);
		builder.createMemory("__swift5_types", "0x2000", 4);
		builder.setBytes("0x1000", new byte[] { 1 });
		builder.setBytes("0x2000", new byte[] { 0, 0, 0, 0 });
		return program;
	}

	@Test
	public void bestEffortPartialMarkupCapturesMarkerAndSkipsReopen() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("SwiftPartial", ProgramBuilder._X86);
		try {
			ProgramDB program = buildPartialSwiftProgram(builder);
			SwiftTypeMetadataAnalyzer analyzer = new SwiftTypeMetadataAnalyzer();
			assertTrue(analyzer.canAnalyze(program));

			MessageLog log = new MessageLog();
			int tx = program.startTransaction("swift partial");
			try {
				assertTrue(analyzer.added(program, new AddressSet(), TaskMonitor.DUMMY, log));
			}
			finally {
				program.endTransaction(tx, true);
			}
			assertTrue("Expected logged per-record diagnostic alongside best-effort completion",
				log.toString().contains("Failed to parse entry point"));
			byte[] captured = analyzer.captureCheckpointState(program);
			assertArrayEquals(new byte[] { 1 }, captured);

			SwiftTypeMetadataAnalyzer resumed = new SwiftTypeMetadataAnalyzer();
			resumed.restoreCheckpointState(program, captured);
			MessageLog replayLog = new MessageLog();
			assertTrue(resumed.added(program, new AddressSet(), TaskMonitor.DUMMY, replayLog));
			assertEquals("", replayLog.toString());
			assertEquals(Boolean.TRUE, getInstanceField("metadataApplied", resumed));
			assertEquals(Boolean.TRUE, getInstanceField("markupAttempted", resumed));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void cancelledAndMalformedExecutionWithholdsStateAndRejectsInvalidPayloads()
			throws Exception {
		ProgramBuilder builder = new ProgramBuilder("SwiftCancel", ProgramBuilder._X86);
		try {
			ProgramDB program = buildPartialSwiftProgram(builder);
			SwiftTypeMetadataAnalyzer cancelledAnalyzer = new SwiftTypeMetadataAnalyzer();
			TaskMonitorAdapter cancelled = new TaskMonitorAdapter(true);
			cancelled.cancel();
			MessageLog log = new MessageLog();
			int tx = program.startTransaction("swift cancel");
			try {
				assertThrows(CancelledException.class,
					() -> cancelledAnalyzer.added(program, new AddressSet(), cancelled, log));
			}
			finally {
				program.endTransaction(tx, false);
			}
			assertNull(cancelledAnalyzer.captureCheckpointState(program));

			SwiftTypeMetadataAnalyzer target = new SwiftTypeMetadataAnalyzer();
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[0]));
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[] { 2 }));
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[] { 0, 1 }));
			target.restoreCheckpointState(program, new byte[] { 1 });
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[] { 1 }));
		}
		finally {
			builder.dispose();
		}
	}
}
