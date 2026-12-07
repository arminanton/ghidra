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
package ghidra.app.plugin.core;

import static org.junit.Assert.*;

import java.awt.Window;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

import org.junit.*;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.*;
import ghidra.app.plugin.core.codebrowser.CodeBrowserPlugin;
import ghidra.app.plugin.core.disassembler.DisassemblerPlugin;
import ghidra.app.plugin.core.navigation.NextPrevAddressPlugin;
import ghidra.app.services.*;
import ghidra.app.util.importer.AnalysisProgressMonitor;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.framework.options.Options;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.test.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class AutoAnalysisWorkerTest extends AbstractGhidraHeadedIntegrationTest {

	private TestEnv env;
	private PluginTool tool;
	private AddressFactory addrFactory;
	private Program program;
	private CodeBrowserPlugin cb;

	@Before
	public void setUp() throws Exception {
		env = new TestEnv();
		tool = env.getTool();
		setupTool(tool);
	}

	private void setupTool(PluginTool tool) throws Exception {
		tool.addPlugin(CodeBrowserPlugin.class.getName());
		tool.addPlugin(NextPrevAddressPlugin.class.getName());
		tool.addPlugin(AutoAnalysisPlugin.class.getName());
		tool.addPlugin(DisassemblerPlugin.class.getName());

		cb = env.getPlugin(CodeBrowserPlugin.class);
	}

	@After
	public void tearDown() {

		tool.cancelCurrentTask();
		waitForBusyTool(tool);

		env.dispose();
	}

	private void loadProgram(String programName) throws Exception {
		ToyProgramBuilder builder = new ToyProgramBuilder(programName, true);
		builder.createMemory("test1", "0x1001000", 0x2000);
		builder.createEntryPoint("0x1001100", "entry");
		builder.addBytesMoveImmediate("0x1001100", (short) 0);
		builder.addBytesCall("0x1001102", "0x100110a");
		builder.addBytesReturn("0x1001106");
		builder.addBytesReturn("0x100110a");
		program = builder.getProgram();

		ProgramManager pm = tool.getService(ProgramManager.class);
		pm.openProgram(program.getDomainFile());
		addrFactory = program.getAddressFactory();
	}

	@Test
	public void testProgressWithCancellationOnlyMonitor() throws Exception {
		TaskMonitorAdapter delegate = new TaskMonitorAdapter(true);
		AtomicLong clock = new AtomicLong();
		LongSupplier nanoTime = clock::get;
		var constructor = AnalysisProgressMonitor.class.getDeclaredConstructor(String.class,
			TaskMonitor.class, LongSupplier.class);
		constructor.setAccessible(true);
		try (var progress = constructor.newInstance("analysis test", delegate, nanoTime)) {
			progress.initialize(10, "Resolving references");
			progress.setProgress(3);
			progress.incrementProgress(1);
			String report = (String) invokeInstanceMethod("snapshot", progress);
			assertTrue(report, report.contains("Resolving references, phase 4/10"));
			assertFalse(report, report.contains("phase ETA"));

			clock.set(1_000_000_000L);
			progress.incrementProgress(1);
			report = (String) invokeInstanceMethod("snapshot", progress);
			assertTrue(report, report.contains("phase 5/10"));
			assertTrue(report, report.contains("phase ETA"));

			progress.setIndeterminate(true);
			report = (String) invokeInstanceMethod("snapshot", progress);
			assertTrue(report, report.contains("phase progress unknown"));
			assertFalse(report, report.contains("phase ETA"));

			delegate.cancel();
			assertThrows(CancelledException.class, progress::checkCancelled);
		}
	}

	@Test
	public void testRestorePendingAnalysisQueue() throws Exception {
		ToyProgramBuilder builder = newCheckpointProgram();
		ToyProgramBuilder restoredBuilder = newCheckpointProgram();
		Path snapshot = createTempFileForTest("queue").toPath();
		Path restoredSnapshot = createTempFileForTest("restored-queue").toPath();
		try {
			var manager = AutoAnalysisManager.getAnalysisManager(builder.getProgram());
			Address start = builder.addr("0x1000");
			Address end = builder.addr("0x10ff");
			manager.blockAdded(new AddressSet(start, end));
			manager.setProtectedLocation(start);
			assertTrue(manager.writePendingQueue(snapshot));

			var restored = AutoAnalysisManager.getAnalysisManager(restoredBuilder.getProgram());
			restored.restorePendingQueue(snapshot);
			assertTrue(restored.getProtectedLocations().contains(start));
			var originalStatus = manager.getRunStatus();
			var restoredStatus = restored.getRunStatus();
			assertEquals(originalStatus.queued(), restoredStatus.queued());
			assertEquals(originalStatus.suspended(), restoredStatus.suspended());
			assertNull(restoredStatus.active());
			assertTrue(restored.writePendingQueue(restoredSnapshot));
			assertEquals(-1L, Files.mismatch(snapshot, restoredSnapshot));
		}
		finally {
			builder.dispose();
			restoredBuilder.dispose();
		}
	}

	@Test
	public void testCheckpointDeferredForArbitraryQueuedCommand() throws Exception {
		ToyProgramBuilder builder = newCheckpointProgram();
		Path snapshot = createTempFileForTest("queue").toPath();
		try {
			var manager = AutoAnalysisManager.getAnalysisManager(builder.getProgram());
			schedule(manager, new SetTestPropertyCommand("pending", 0), 0);
			assertFalse(manager.writePendingQueue(snapshot));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void testCheckpointRestoresStateForAnalyzerWithoutPendingWork() throws Exception {
		ToyProgramBuilder builder = newCheckpointProgram();
		ToyProgramBuilder restoredBuilder = newCheckpointProgram();
		Path snapshot = createTempFileForTest("queue").toPath();
		try {
			var manager = AutoAnalysisManager.getAnalysisManager(builder.getProgram());
			var participant = new CheckpointAnalyzer();
			participant.cursor = 37;
			addCheckpointParticipant(manager, participant);
			manager.blockAdded(new AddressSet(builder.addr("0x1000")));
			assertTrue(manager.writePendingQueue(snapshot));

			var restored = AutoAnalysisManager.getAnalysisManager(restoredBuilder.getProgram());
			var restoredParticipant = new CheckpointAnalyzer();
			addCheckpointParticipant(restored, restoredParticipant);
			assertEquals(0, restoredParticipant.cursor);
			restored.restorePendingQueue(snapshot);
			assertEquals(37, restoredParticipant.cursor);
		}
		finally {
			builder.dispose();
			restoredBuilder.dispose();
		}
	}

	private void addCheckpointParticipant(AutoAnalysisManager manager, CheckpointAnalyzer analyzer)
			throws Exception {
		var participants = new AnalysisTaskList(manager, "test checkpoint participant");
		participants.add(analyzer);

		// Add a participant without changing the manager's routing for block-added work.
		var taskLists = (AnalysisTaskList[]) getInstanceField("taskArray", manager);
		var extendedLists = Arrays.copyOf(taskLists, taskLists.length + 1);
		extendedLists[taskLists.length] = participants;
		setInstanceField("taskArray", manager, extendedLists);
	}

	private static class CheckpointAnalyzer extends AbstractAnalyzer
			implements AnalyzerCheckpointState {
		private int cursor;

		CheckpointAnalyzer() {
			super("Test checkpoint state", "Tracks private state", AnalyzerType.BYTE_ANALYZER);
		}

		@Override
		public boolean added(Program p, AddressSetView set, TaskMonitor monitor, MessageLog log) {
			return true;
		}

		@Override
		public int getCheckpointStateVersion() {
			return 1;
		}

		@Override
		public byte[] captureCheckpointState(Program p) {
			return new byte[] { (byte) cursor };
		}

		@Override
		public void restoreCheckpointState(Program p, byte[] state) {
			cursor = state[0];
		}
	}

	private ToyProgramBuilder newCheckpointProgram() throws Exception {
		ToyProgramBuilder builder = new ToyProgramBuilder("checkpoint", true);
		builder.createMemory("program", "0x1000", 0x100);
		builder.withTransaction(() -> builder.getProgram().setExecutableSHA256("0".repeat(64)));
		return builder;
	}

	private AnalysisWorker worker = new AnalysisWorker() {

		@Override
		public String getWorkerName() {
			return "testAutoAnalyzeDisableResume";
		}

		@Override
		public boolean analysisWorkerCallback(Program p, Object workerContext,
				TaskMonitor monitor) {

			// Can't invoke action since we are in background task here

			Options list = p.getOptions("TEST");
			assertTrue("Higher priorty analysis task failed to run first",
				list.getBoolean("p0", false));
			assertTrue("Lower priorty analysis task failed to run last",
				!list.getBoolean("p1", false));

			cb.goToField(addr("0x1001100"), "Operands", 0, 0);
			assertNull(p.getListing().getFunctionAt(addr("0x100110a")));

			DisassembleCommand cmd = new DisassembleCommand(addr("0x1001100"), null, true);
			cmd.applyTo(p, monitor);

			return true;
		}
	};

	/**
	 * Test running an AnalysisWorker from an ad hoc thread (i.e., Main)
	 * with events ignored by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableIgnoreResumeAdhocThreadWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);

		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);
		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		try {
			mgr.scheduleWorker(worker, null, false, TaskMonitor.DUMMY);
		}
		catch (Exception e) {
			failWithException("Unexpected exception", e);
		}

		verifyProgramStateThenUndo(false);
	}

	/**
	 * Test running an AnalysisWorker from an adhoc thread (i.e., Main)
	 * with events used by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableResumeAdhocThreadWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);
		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		try {
			mgr.scheduleWorker(worker, null, true, TaskMonitor.DUMMY);
		}
		catch (Exception e) {
			failWithException("Unexpected exception", e);
		}

		verifyProgramStateThenUndo(true);
	}

	/**
	 * Test running an AnalysisWorker from an analysis task thread
	 * with events ignored by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableIgnoreResumeAnalysisTaskWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);
		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		WorkerBackgroundTestCmd cmd = new WorkerBackgroundTestCmd(false);
		schedule(mgr, cmd, 0);
		cmd.waitUntilFinished();

		if (cmd.error != null) {
			failWithException("Unexpected exception", cmd.error);
		}

		verifyProgramStateThenUndo(false);
	}

	/**
	 * Test running an AnalysisWorker from an analysis task thread
	 * with events used by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableResumeAnalysisTaskWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);
		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		WorkerBackgroundTestCmd cmd = new WorkerBackgroundTestCmd(true);
		schedule(mgr, cmd, 0);
		cmd.waitUntilFinished();

		if (cmd.error != null) {
			failWithException("Unexpected exception", cmd.error);
		}

		verifyProgramStateThenUndo(true);
	}

	/**
	 * Test running an AnalysisWorker from a tool task thread
	 * with events ignored by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableIgnoreResumeToolTaskWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);

		WorkerBackgroundTestCmd cmd = new WorkerBackgroundTestCmd(false);
		tool.scheduleFollowOnCommand(cmd, program);
		cmd.waitUntilFinished();

		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		if (cmd.error != null) {
			Assert.fail("Unexpected exception");
		}

		verifyProgramStateThenUndo(false);
	}

	/**
	 * Test running an AnalysisWorker from a tool task thread 
	 * with events used by analysis at various priority levels.
	 * @throws Exception 
	 */
	@Test
	public void testDisableResumeToolTaskWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);

		WorkerBackgroundTestCmd cmd = new WorkerBackgroundTestCmd(true);
		tool.scheduleFollowOnCommand(cmd, program);
		cmd.waitUntilFinished();

		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		if (cmd.error != null) {
			Assert.fail("Unexpected exception");
		}

		verifyProgramStateThenUndo(true);
	}

	/**
	 * Test attempt to run an AnalysisWorker from swing thread
	 * @throws Exception 
	 */
	@Test
	public void testSwingThreadWorkerInvocation() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		final AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		schedule(mgr, new SetTestPropertyCommand("p0", 500), 0);
		schedule(mgr, new SetTestPropertyCommand("p1", 500), 10);

		Runnable r = () -> {
			try {
				mgr.scheduleWorker(worker, null, false, TaskMonitor.DUMMY);
				Assert.fail("Expected UnsupportedOperationException");
			}
			catch (UnsupportedOperationException e1) {
				// expected
			}
			catch (Exception e2) {
				failWithException("Unexpected exception", e2);
			}
		};

		runSwing(r);
	}

	@Test
	public void testWorkerCancelled() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		TaskMonitor myMonitor = new TaskMonitorAdapter();
		myMonitor.setCancelEnabled(true);

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		try {
			mgr.scheduleWorker(new AnalysisWorker() {

				@Override
				public String getWorkerName() {
					return "CancelTest";
				}

				@Override
				public boolean analysisWorkerCallback(Program p, Object workerContext,
						TaskMonitor monitor) throws Exception, CancelledException {
					monitor.cancel();
					return false;
				}
			}, null, false, myMonitor);
			Assert.fail("CancelledException expected");
		}
		catch (CancelledException e) {
			// expected
		}
		catch (Exception e) {
			failWithException("Unexpected exception", e);
		}

		assertTrue(myMonitor.isCancelled());

	}

	@Test
	public void testBlockerCancelled() throws Exception {
		env.showTool();
		loadProgram("notepad_empty");

		TaskMonitor myMonitor = new TaskMonitorAdapter();
		myMonitor.setCancelEnabled(true);

		AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(program);
		try {
			mgr.scheduleWorker(new AnalysisWorker() {

				@Override
				public String getWorkerName() {
					return "CancelTest";
				}

				@Override
				public boolean analysisWorkerCallback(Program p, Object workerContext,
						TaskMonitor monitor) throws Exception, CancelledException {

					// Click Cancel on modal blocker dialog 
					Window blockerDialog = waitForWindow("CancelTest");
					assertNotNull(blockerDialog);
					pressButtonByText(blockerDialog, "Cancel");

					Window confirmDialog = waitForWindow("Cancel?");
					assertNotNull(confirmDialog);
					pressButtonByText(confirmDialog, "Yes");
					waitForSwing();

					monitor.checkCancelled();

					Assert.fail("CancelledException expected");

					return false;
				}
			}, null, false, myMonitor);
			Assert.fail("CancelledException expected");
		}
		catch (CancelledException e) {
			// expected
		}
		catch (Exception e) {
			failWithException("Unexpected exception", e);
		}

		assertTrue(myMonitor.isCancelled());
	}

	private Address addr(String address) {
		return addrFactory.getAddress(address);
	}

	@SuppressWarnings("unused")
	private void closeProgram() {
		ProgramManager pm = tool.getService(ProgramManager.class);
		pm.closeProgram();
	}

	private void verifyProgramStateThenUndo(boolean functionShouldExist) {

		waitForBusyTool(tool);

		// verify that function does not get created when resumed
		cb.goToField(addr("0x1001100"), "Operands", 0, 0);
		Function f = program.getListing().getFunctionAt(addr("0x100110a"));
		if (functionShouldExist) {
			assertNotNull("Function should have been analyzed", f);
		}
		else {
			assertNull("Function should not have been analyzed", f);
		}

		Options list = program.getOptions("TEST");
		assertTrue("Lower priorty analysis task failed to complete after worker",
			list.getBoolean("p1", false));

		try {
			program.undo();
		}
		catch (IOException e) {
			Assert.fail("Unexpected exception");
		}
	}

	private void schedule(AutoAnalysisManager mgr, BackgroundCommand<Program> cmd, int priority) {
		invokeInstanceMethod("schedule", mgr, new Class[] { BackgroundCommand.class, int.class },
			new Object[] { cmd, priority });
	}

	private static class SetTestPropertyCommand extends BackgroundCommand<Program> {
		private final String property;
		private final long delay;

		SetTestPropertyCommand(String property, long delay) {
			super("SetTestProperty", false, false, false);
			this.property = property;
			this.delay = delay;
		}

		@Override
		public boolean applyTo(Program p, TaskMonitor monitor) {
			try {
				Thread.sleep(delay);
			}
			catch (InterruptedException e) {
				Assert.fail();// should never happen
			}

			Options list = p.getOptions("TEST");
			list.setBoolean(property, true);
			return true;
		}
	}

	private class WorkerBackgroundTestCmd extends BackgroundCommand<Program> {

		private final boolean analyzeChanges;
		private volatile boolean isFinished = false;
		private Exception error;

		WorkerBackgroundTestCmd(boolean analyzeChanges) {
			super("WorkerBackgroundCmd", false, true, false);
			this.analyzeChanges = analyzeChanges;
		}

		@Override
		public boolean applyTo(Program p, TaskMonitor monitor) {
			AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(p);
			try {
				return mgr.scheduleWorker(worker, null, analyzeChanges, TaskMonitor.DUMMY);
			}
			catch (Exception e) {
				error = e;
			}
			finally {
				synchronized (this) {
					isFinished = true;
					notifyAll();
				}
			}
			return false;
		}

		synchronized void waitUntilFinished() {
			if (!isFinished) {
				try {
					wait();
				}
				catch (InterruptedException e) {
					// ignore
				}
			}
		}
	}

}
