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
import ghidra.app.util.opinion.MachoLoader;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSet;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class ObjcTypeMetadataAnalyzerCheckpointTest extends AbstractGenericTest {

	private ProgramDB buildPartialObjc2Program(ProgramBuilder builder) throws Exception {
		ProgramDB program = builder.getProgram();
		builder.withTransaction(() -> program.setExecutableFormat(MachoLoader.MACH_O_NAME));
		// Pointer to an unmapped address triggers a best-effort logged per-record parse error in Objc2TypeMetadata
		byte[] badPtr = new byte[] { 0x00, 0x00, 0x00, 0x00, 0x7f, 0x00, 0x00, 0x00 };
		builder.createMemory("__objc_catlist", "0x1000", 8);
		builder.setBytes("0x1000", badPtr);
		return program;
	}

	@Test
	public void bestEffortPartialMarkupCapturesMarkerClosesParserAndSkipsReopenPass()
			throws Exception {
		ProgramBuilder builder = new ProgramBuilder("ObjcPartialCheckpoint", ProgramBuilder._TOY64_LE);
		try {
			ProgramDB program = buildPartialObjc2Program(builder);
			ObjcTypeMetadataAnalyzer analyzer = new ObjcTypeMetadataAnalyzer();
			assertTrue(analyzer.canAnalyze(program));

			MessageLog log = new MessageLog();
			int tx = program.startTransaction("ObjC partial markup");
			try {
				assertTrue(analyzer.added(program, new AddressSet(), TaskMonitor.DUMMY, log));
			}
			finally {
				program.endTransaction(tx, true);
			}
			assertFalse("Expected logged per-record diagnostic alongside best-effort completion",
				log.toString().isEmpty());
			byte[] captured = analyzer.captureCheckpointState(program);
			assertArrayEquals(new byte[] { 1 }, captured);

			analyzer.analysisEnded(program);
			assertNull(getInstanceField("typeMetadata", analyzer));

			ObjcTypeMetadataAnalyzer resumed = new ObjcTypeMetadataAnalyzer();
			resumed.restoreCheckpointState(program, captured);
			MessageLog replayLog = new MessageLog();
			assertTrue(resumed.added(program, new AddressSet(), TaskMonitor.DUMMY, replayLog));
			assertEquals("", replayLog.toString());
			assertNull(getInstanceField("typeMetadata", resumed));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void cancelledExecutionWithholdsCheckpointStateAndRejectsMalformedPayloads()
			throws Exception {
		ProgramBuilder builder = new ProgramBuilder("ObjcCancelCheckpoint", ProgramBuilder._TOY64_LE);
		try {
			ProgramDB program = buildPartialObjc2Program(builder);
			ObjcTypeMetadataAnalyzer analyzer = new ObjcTypeMetadataAnalyzer();
			TaskMonitorAdapter cancelled = new TaskMonitorAdapter(true);
			cancelled.cancel();
			MessageLog log = new MessageLog();

			int tx = program.startTransaction("ObjC cancel");
			try {
				assertThrows(CancelledException.class,
					() -> analyzer.added(program, new AddressSet(), cancelled, log));
			}
			finally {
				program.endTransaction(tx, false);
			}
			assertNull(analyzer.captureCheckpointState(program));

			ObjcTypeMetadataAnalyzer target = new ObjcTypeMetadataAnalyzer();
			assertThrows(IOException.class, () -> target.restoreCheckpointState(program, new byte[0]));
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[] { 2 }));
			assertThrows(IOException.class,
				() -> target.restoreCheckpointState(program, new byte[] { 0, 1 }));
			// Cannot restore while an active parser is open on the analyzer
			ObjcTypeMetadataAnalyzer active = new ObjcTypeMetadataAnalyzer();
			int activeTx = program.startTransaction("ObjC active parser");
			try {
				assertTrue(active.added(program, new AddressSet(), TaskMonitor.DUMMY, new MessageLog()));
			}
			finally {
				program.endTransaction(activeTx, true);
			}
			assertNotNull(getInstanceField("typeMetadata", active));
			assertThrows(IOException.class,
				() -> active.restoreCheckpointState(program, new byte[] { 1 }));
			active.analysisEnded(program);
			assertNull(getInstanceField("typeMetadata", active));
		}
		finally {
			builder.dispose();
		}
	}
}
