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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import generic.test.AbstractGenericTest;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerCheckpointState;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

public class AnalyzerCheckpointStateTest extends AbstractGenericTest {

	@Rule
	public TemporaryFolder temporaryFolder = new TemporaryFolder();

	private static final class ParticipantAnalyzer extends AbstractAnalyzer
			implements AnalyzerCheckpointState {
		private byte[] state;
		private final boolean throwOnRestore;
		private final AtomicBoolean restored = new AtomicBoolean();
		private final AtomicBoolean mutatedBeforeNextFailure = new AtomicBoolean();

		ParticipantAnalyzer(String name, AnalysisPriority priority, byte[] initialState,
				boolean throwOnRestore) {
			super(name, "Checkpoint participant test", AnalyzerType.BYTE_ANALYZER);
			setDefaultEnablement(true);
			setPriority(priority);
			this.state = initialState;
			this.throwOnRestore = throwOnRestore;
		}

		@Override
		public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log) {
			return true;
		}

		@Override
		public int getCheckpointStateVersion() {
			return 1;
		}

		@Override
		public byte[] captureCheckpointState(Program program) {
			return state;
		}

		@Override
		public void restoreCheckpointState(Program program, byte[] payload) throws IOException {
			mutatedBeforeNextFailure.set(true);
			this.state = payload.clone();
			if (throwOnRestore) {
				throw new IOException("simulated second participant restore failure");
			}
			restored.set(true);
		}
	}

	private static AnalysisScheduler registerByteParticipant(AutoAnalysisManager mgr,
			ParticipantAnalyzer analyzer) {
		AnalysisTaskList byteTasks = (AnalysisTaskList) getInstanceField("byteTasks", mgr);
		byteTasks.add(analyzer);
		var it = byteTasks.iterator();
		while (it.hasNext()) {
			AnalysisScheduler scheduler = it.next();
			if (scheduler.getAnalyzer() == analyzer) {
				return scheduler;
			}
		}
		throw new IllegalStateException("Scheduler not registered for " + analyzer.getName());
	}

	@Test
	public void partialParticipantRestoreFailureRequiresDiscardAndFreshRetry() throws Exception {
		Path snapshot = temporaryFolder.getRoot().toPath().resolve("queue-v4.gz");

		ProgramBuilder srcBuilder = new ProgramBuilder("CheckpointParticipantSrc", ProgramBuilder._TOY);
		try {
			srcBuilder.createMemory("code", "0x1000", 16);
			srcBuilder.withTransaction(
				() -> srcBuilder.getProgram().setExecutableSHA256("a".repeat(64)));
			ProgramDB src = srcBuilder.getProgram();
			AutoAnalysisManager srcMgr = AutoAnalysisManager.getAnalysisManager(src);
			var srcA = new ParticipantAnalyzer("AlphaParticipant", AnalysisPriority.FORMAT_ANALYSIS,
				"alpha-state".getBytes(StandardCharsets.UTF_8), false);
			var srcB = new ParticipantAnalyzer("BetaParticipant", AnalysisPriority.LOW_PRIORITY,
				"beta-state".getBytes(StandardCharsets.UTF_8), false);
			AnalysisScheduler schedA = registerByteParticipant(srcMgr, srcA);
			registerByteParticipant(srcMgr, srcB);
			schedA.added(srcBuilder.addr("0x1000"));
			assertTrue(srcMgr.writePendingQueue(snapshot));
		}
		finally {
			srcBuilder.dispose();
		}

		// First destination: participant 1 mutates state, participant 2 throws IOException
		ProgramBuilder failedBuilder =
			new ProgramBuilder("CheckpointParticipantFailed", ProgramBuilder._TOY);
		var failA = new ParticipantAnalyzer("AlphaParticipant", AnalysisPriority.FORMAT_ANALYSIS,
			new byte[0], false);
		var failB = new ParticipantAnalyzer("BetaParticipant", AnalysisPriority.LOW_PRIORITY,
			new byte[0], true);
		try {
			failedBuilder.createMemory("code", "0x1000", 16);
			failedBuilder.withTransaction(
				() -> failedBuilder.getProgram().setExecutableSHA256("a".repeat(64)));
			ProgramDB failDest = failedBuilder.getProgram();
			AutoAnalysisManager failMgr = AutoAnalysisManager.getAnalysisManager(failDest);
			registerByteParticipant(failMgr, failA);
			registerByteParticipant(failMgr, failB);
			assertThrows(IOException.class, () -> failMgr.restorePendingQueue(snapshot));
			assertTrue(failA.mutatedBeforeNextFailure.get());
			assertEquals("alpha-state", new String(failA.state, StandardCharsets.UTF_8));
			assertFalse(failB.restored.get());
		}
		finally {
			failedBuilder.dispose();
		}

		// Caller discards failed Program + AutoAnalysisManager and retries into a fresh Program
		ProgramBuilder cleanBuilder =
			new ProgramBuilder("CheckpointParticipantClean", ProgramBuilder._TOY);
		try {
			cleanBuilder.createMemory("code", "0x1000", 16);
			cleanBuilder.withTransaction(
				() -> cleanBuilder.getProgram().setExecutableSHA256("a".repeat(64)));
			ProgramDB cleanDest = cleanBuilder.getProgram();
			AutoAnalysisManager cleanMgr = AutoAnalysisManager.getAnalysisManager(cleanDest);
			var cleanA = new ParticipantAnalyzer("AlphaParticipant",
				AnalysisPriority.FORMAT_ANALYSIS, new byte[0], false);
			var cleanB = new ParticipantAnalyzer("BetaParticipant", AnalysisPriority.LOW_PRIORITY,
				new byte[0], false);
			registerByteParticipant(cleanMgr, cleanA);
			registerByteParticipant(cleanMgr, cleanB);
			cleanMgr.restorePendingQueue(snapshot);
			assertTrue(cleanA.restored.get());
			assertTrue(cleanB.restored.get());
			assertEquals("alpha-state", new String(cleanA.state, StandardCharsets.UTF_8));
			assertEquals("beta-state", new String(cleanB.state, StandardCharsets.UTF_8));
		}
		finally {
			cleanBuilder.dispose();
		}
	}
}
