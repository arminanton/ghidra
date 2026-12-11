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

import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import generic.test.AbstractGenericTest;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager.QueueCaptureResult;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class AccountableAnalysisRecoveryTest extends AbstractGenericTest {

	@Rule
	public TemporaryFolder temporaryFolder = new TemporaryFolder();

	private static AnalysisScheduler registerByteAnalyzer(AutoAnalysisManager mgr,
			AbstractAnalyzer analyzer) {
		AnalysisTaskList byteTasks =
			(AnalysisTaskList) AbstractGenericTest.getInstanceField("byteTasks", mgr);
		byteTasks.add(analyzer);
		for (var it = byteTasks.iterator(); it.hasNext();) {
			AnalysisScheduler scheduler = it.next();
			if (scheduler.getAnalyzer() == analyzer) {
				return scheduler;
			}
		}
		throw new AssertionError("Scheduler not registered for " + analyzer.getName());
	}

	private static AbstractAnalyzer cancellingAnalyzer(String name, boolean cancelNow) {
		return new AbstractAnalyzer(name, "Test analyzer", AnalyzerType.BYTE_ANALYZER) {
			{
				setDefaultEnablement(true);
				setPriority(AnalysisPriority.FORMAT_ANALYSIS);
			}

			@Override
			public boolean added(Program p, AddressSetView set, TaskMonitor m, MessageLog log)
					throws CancelledException {
				if (cancelNow) {
					m.cancel();
					throw new CancelledException("local cancel");
				}
				return true;
			}
		};
	}

	private static AbstractAnalyzer followAnalyzer(String name) {
		return new AbstractAnalyzer(name, "Follow-up analyzer", AnalyzerType.BYTE_ANALYZER) {
			{
				setDefaultEnablement(true);
				setPriority(AnalysisPriority.LOW_PRIORITY);
			}

			@Override
			public boolean added(Program p, AddressSetView set, TaskMonitor m, MessageLog log) {
				return true;
			}
		};
	}

	@Test
	public void cancellationInvalidationSurvivesReAnalyzeAllAndRecoversInFreshManager()
			throws Exception {
		String sha256 = "0".repeat(64);
		Path validSnapshot = temporaryFolder.getRoot().toPath().resolve("valid-queue.gz");
		Path suppressedAfterCancel =
			temporaryFolder.getRoot().toPath().resolve("suppressed-cancel.gz");
		Path suppressedAfterReAnalyze =
			temporaryFolder.getRoot().toPath().resolve("suppressed-reanalyze.gz");
		Path freshSnapshot = temporaryFolder.getRoot().toPath().resolve("fresh-queue.gz");

		ProgramBuilder dirtyBuilder =
			new ProgramBuilder("AccountableDirty", ProgramBuilder._TOY);
		try {
			ProgramDB dirtyProgram = dirtyBuilder.getProgram();
			dirtyBuilder.createMemory("code", "0x1000", 32);
			dirtyBuilder.withTransaction(() -> dirtyProgram.setExecutableSHA256(sha256));
			AutoAnalysisManager dirtyMgr = AutoAnalysisManager.getAnalysisManager(dirtyProgram);

			AnalysisScheduler cancelScheduler =
				registerByteAnalyzer(dirtyMgr, cancellingAnalyzer("CancelCheckpoint", true));
			AnalysisScheduler followScheduler =
				registerByteAnalyzer(dirtyMgr, followAnalyzer("FollowCheckpoint"));

			cancelScheduler.added(dirtyBuilder.addr("0x1000"));
			followScheduler.added(dirtyBuilder.addr("0x1000"));

			assertEquals(QueueCaptureResult.WRITTEN,
				dirtyMgr.writePendingQueueWithStatus(validSnapshot));
			assertTrue(Files.isRegularFile(validSnapshot));

			TaskMonitorAdapter cancelMonitor = new TaskMonitorAdapter();
			cancelMonitor.setCancelEnabled(true);
			dirtyBuilder.withTransaction(() -> dirtyMgr.startAnalysis(cancelMonitor, false));

			assertTrue(dirtyMgr.hasCancelledAnalysisWork());
			assertTrue(dirtyMgr.isCheckpointInvalidated());
			assertEquals(QueueCaptureResult.CALLBACK_CANCELLED,
				dirtyMgr.getRunStatus().checkpointInvalidReason());
			assertEquals(QueueCaptureResult.CALLBACK_CANCELLED,
				dirtyMgr.writePendingQueueWithStatus(suppressedAfterCancel));
			assertFalse(Files.exists(suppressedAfterCancel));

			dirtyMgr.reAnalyzeAll(null);
			assertTrue(dirtyMgr.hasCancelledAnalysisWork());
			assertTrue(dirtyMgr.isCheckpointInvalidated());
			assertEquals(QueueCaptureResult.CALLBACK_CANCELLED,
				dirtyMgr.writePendingQueueWithStatus(suppressedAfterReAnalyze));
			assertFalse(Files.exists(suppressedAfterReAnalyze));
		}
		finally {
			dirtyBuilder.dispose();
		}

		ProgramBuilder freshBuilder =
			new ProgramBuilder("AccountableFresh", ProgramBuilder._TOY);
		try {
			ProgramDB freshProgram = freshBuilder.getProgram();
			freshBuilder.createMemory("code", "0x1000", 32);
			freshBuilder.withTransaction(() -> freshProgram.setExecutableSHA256(sha256));
			AutoAnalysisManager freshMgr = AutoAnalysisManager.getAnalysisManager(freshProgram);

			registerByteAnalyzer(freshMgr, cancellingAnalyzer("CancelCheckpoint", false));
			registerByteAnalyzer(freshMgr, followAnalyzer("FollowCheckpoint"));

			freshMgr.restorePendingQueue(validSnapshot);
			assertFalse(freshMgr.hasCancelledAnalysisWork());
			assertFalse(freshMgr.isCheckpointInvalidated());
			assertNull(freshMgr.getRunStatus().checkpointInvalidReason());
			assertEquals(QueueCaptureResult.WRITTEN,
				freshMgr.writePendingQueueWithStatus(freshSnapshot));
			assertTrue(Files.isRegularFile(freshSnapshot));
		}
		finally {
			freshBuilder.dispose();
		}
	}

	@Test
	public void ordinaryTraceOffDispatchCompletesWithoutInvalidationAndReportsStatus()
			throws Exception {
		String prevTrace = System.getProperty("ghidra.analysis.trace");
		System.clearProperty("ghidra.analysis.trace");
		ProgramBuilder builder = new ProgramBuilder("AccountableTraceOff", ProgramBuilder._TOY);
		try {
			ProgramDB program = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);

			AnalysisScheduler okScheduler =
				registerByteAnalyzer(mgr, cancellingAnalyzer("NormalTraceOffAnalyzer", false));
			okScheduler.added(builder.addr("0x1000"));
			builder.withTransaction(() -> mgr.startAnalysis(TaskMonitor.DUMMY, false));

			assertFalse(mgr.hasCancelledAnalysisWork());
			assertFalse(mgr.isCheckpointInvalidated());
			AnalysisRunStatus status = mgr.getRunStatus();
			assertFalse(status.running());
			assertNull(status.checkpointInvalidReason());
			assertTrue(status.workloads()
					.stream()
					.anyMatch(w -> "NormalTraceOffAnalyzer".equals(w.name()) &&
						w.returnedTrue() == 1 && w.failed() == 0 && w.cancelled() == 0));
		}
		finally {
			if (prevTrace != null) {
				System.setProperty("ghidra.analysis.trace", prevTrace);
			}
			builder.dispose();
		}
	}
}
