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
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import generic.test.AbstractGenericTest;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.AddressSetView;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class AutoAnalysisCheckpointTest extends AbstractGenericTest {

	@Rule
	public TemporaryFolder temporaryFolder = new TemporaryFolder();

	@Test
	public void cancelledAnalyzerInvalidatesCheckpointPublication() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("CancelCheckpoint", ProgramBuilder._TOY);
		try {
			builder.createMemory("code", "0x1000", 16);
			builder.withTransaction(() -> builder.getProgram().setExecutableSHA256("0".repeat(64)));
			ProgramDB program = builder.getProgram();
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);

			TaskMonitorAdapter monitor = new TaskMonitorAdapter();
			monitor.setCancelEnabled(true);
			AtomicInteger secondCallbacks = new AtomicInteger();

			AbstractAnalyzer cancellingAnalyzer = new AbstractAnalyzer("CancelTestAnalyzer",
				"Locally cancels during callback", AnalyzerType.BYTE_ANALYZER) {
				{
					setDefaultEnablement(true);
					setPriority(AnalysisPriority.FORMAT_ANALYSIS);
				}

				@Override
				public boolean added(ghidra.program.model.listing.Program p, AddressSetView set,
						TaskMonitor m, MessageLog log) throws CancelledException {
					try {
						p.getMemory().setByte(builder.addr("0x1000"), (byte) 0x42);
					}
					catch (Exception e) {
						throw new AssertionError(e);
					}
					throw new CancelledException("simulated local cancellation");
				}
			};
			AbstractAnalyzer followUpAnalyzer = new AbstractAnalyzer("FollowUpAnalyzer",
				"Keeps queue non-empty", AnalyzerType.BYTE_ANALYZER) {
				{
					setDefaultEnablement(true);
					setPriority(AnalysisPriority.LOW_PRIORITY);
				}

				@Override
				public boolean added(ghidra.program.model.listing.Program p, AddressSetView set,
						TaskMonitor m, MessageLog log) {
					secondCallbacks.incrementAndGet();
					return true;
				}
			};

			AnalysisScheduler scheduler1 = new AnalysisScheduler(mgr, cancellingAnalyzer);
			AnalysisScheduler scheduler2 = new AnalysisScheduler(mgr, followUpAnalyzer);
			scheduler1.added(builder.addr("0x1000"));
			scheduler2.added(builder.addr("0x1004"));

			Path validDestination = temporaryFolder.getRoot().toPath().resolve("valid.queue.gz");
			assertTrue(mgr.writePendingQueue(validDestination));
			assertTrue(Files.isRegularFile(validDestination));
			byte[] priorBytes = Files.readAllBytes(validDestination);

			Path suppressed = temporaryFolder.getRoot().toPath().resolve("suppressed-cancel.queue.gz");
			AtomicBoolean boundaryChecked = new AtomicBoolean();
			AtomicBoolean boundaryWriteResult = new AtomicBoolean(true);
			mgr.setCheckpointBoundary(() -> {
				if (mgr.isCheckpointInvalidated() && !boundaryChecked.getAndSet(true)) {
					try {
						boundaryWriteResult.set(mgr.writePendingQueue(suppressed));
					}
					catch (Exception e) {
						throw new AssertionError(e);
					}
				}
			});

			builder.withTransaction(() -> mgr.startAnalysis(monitor, false));

			assertFalse(monitor.isCancelled());
			assertTrue(mgr.isCheckpointInvalidated());
			assertTrue(boundaryChecked.get());
			assertFalse(boundaryWriteResult.get());
			assertEquals(1, secondCallbacks.get());
			assertFalse(mgr.writePendingQueue(suppressed));
			assertFalse(Files.exists(suppressed));
			assertArrayEquals(priorBytes, Files.readAllBytes(validDestination));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void throwingAnalyzerInvalidatesCheckpointPublication() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("ThrowCheckpoint", ProgramBuilder._TOY);
		try {
			builder.createMemory("code", "0x1000", 16);
			builder.withTransaction(() -> builder.getProgram().setExecutableSHA256("0".repeat(64)));
			ProgramDB program = builder.getProgram();
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);

			AtomicInteger secondCallbacks = new AtomicInteger();
			AbstractAnalyzer throwingAnalyzer = new AbstractAnalyzer("ThrowTestAnalyzer",
				"Throws runtime exception during callback", AnalyzerType.BYTE_ANALYZER) {
				{
					setDefaultEnablement(true);
					setPriority(AnalysisPriority.FORMAT_ANALYSIS);
				}

				@Override
				public boolean added(ghidra.program.model.listing.Program p, AddressSetView set,
						TaskMonitor m, MessageLog log) {
					throw new IllegalStateException("simulated analyzer failure");
				}
			};
			AbstractAnalyzer followUpAnalyzer = new AbstractAnalyzer("FollowUpAfterThrow",
				"Keeps queue non-empty", AnalyzerType.BYTE_ANALYZER) {
				{
					setDefaultEnablement(true);
					setPriority(AnalysisPriority.LOW_PRIORITY);
				}

				@Override
				public boolean added(ghidra.program.model.listing.Program p, AddressSetView set,
						TaskMonitor m, MessageLog log) {
					secondCallbacks.incrementAndGet();
					return true;
				}
			};

			AnalysisScheduler scheduler1 = new AnalysisScheduler(mgr, throwingAnalyzer);
			AnalysisScheduler scheduler2 = new AnalysisScheduler(mgr, followUpAnalyzer);
			scheduler1.added(builder.addr("0x1000"));
			scheduler2.added(builder.addr("0x1004"));

			Path validDestination = temporaryFolder.getRoot().toPath().resolve("valid-before-throw.queue.gz");
			assertTrue(mgr.writePendingQueue(validDestination));
			assertTrue(Files.isRegularFile(validDestination));

			Path suppressed = temporaryFolder.getRoot().toPath().resolve("suppressed-throw.queue.gz");
			AtomicBoolean boundaryChecked = new AtomicBoolean();
			AtomicBoolean boundaryWriteResult = new AtomicBoolean(true);
			mgr.setCheckpointBoundary(() -> {
				if (mgr.isCheckpointInvalidated() && !boundaryChecked.getAndSet(true)) {
					try {
						boundaryWriteResult.set(mgr.writePendingQueue(suppressed));
					}
					catch (Exception e) {
						throw new AssertionError(e);
					}
				}
			});

			builder.withTransaction(() -> mgr.startAnalysis(TaskMonitor.DUMMY, false));

			assertTrue(mgr.isCheckpointInvalidated());
			assertTrue(boundaryChecked.get());
			assertFalse(boundaryWriteResult.get());
			assertEquals(1, secondCallbacks.get());
			assertFalse(mgr.writePendingQueue(suppressed));
			assertFalse(Files.exists(suppressed));
		}
		finally {
			builder.dispose();
		}
	}
}
