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

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JFrame;
import javax.swing.SwingUtilities;

import org.junit.Test;

import docking.ComponentProvider;
import ghidra.test.AbstractGhidraHeadedIntegrationTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.test.DummyTool;

public class AnalysisStatusProviderTest extends AbstractGhidraHeadedIntegrationTest {

	private static final class TestTool extends DummyTool {
		@Override
		public void removeComponentProvider(ComponentProvider provider) {
			// no-op for standalone unit test
		}
	}

	private static AnalysisRunStatus healthyStatus(String label) {
		AnalysisRunStatus.Workload workload =
			new AnalysisRunStatus.Workload(label, 1, 0, 1L, 1L, 0L, 0L, 0L, 1_000_000L,
				0L, 0L, 0L, 0L, 0L, 0L, 0L, null, 0L);
		AnalysisRunStatus.ActiveTask active =
			new AnalysisRunStatus.ActiveTask(label, 1, 1_000_000L, null, -1L, -1L);
		return new AnalysisRunStatus(true, 0, 0, active, List.of(workload), 0L, 0L, null, null);
	}

	private static void waitUntil(java.util.function.BooleanSupplier condition,
			java.util.function.Supplier<String> messageSupplier)
			throws Exception {
		long deadline = System.currentTimeMillis() + 5000;
		while (System.currentTimeMillis() < deadline) {
			AtomicBoolean ok = new AtomicBoolean();
			SwingUtilities.invokeAndWait(() -> ok.set(condition.getAsBoolean()));
			if (ok.get()) {
				return;
			}
			Thread.sleep(20);
		}
		fail(messageSupplier.get());
	}

	@Test
	public void transientFailureRecoversAutomaticallyAndRetryResumesAfterExhaustion()
			throws Exception {
		ProgramBuilder builder = new ProgramBuilder("StatusRetry", ProgramBuilder._TOY);
		JFrame frame = new JFrame("StatusRetry");
		AtomicReference<AnalysisStatusProvider> providerRef = new AtomicReference<>();
		try {
			ProgramDB program = builder.getProgram();
			AtomicInteger mode = new AtomicInteger(0); // 0=fail once, 1=healthy, 2=fail always
			AtomicInteger calls = new AtomicInteger();

			SwingUtilities.invokeAndWait(() -> {
				AnalysisStatusProvider provider = new AnalysisStatusProvider(new TestTool(), "test", mgr -> {
					int call = calls.incrementAndGet();
					int m = mode.get();
					if (m == 0 && call == 1) {
						throw new IllegalStateException("transient error");
					}
					if (m == 2) {
						throw new IllegalStateException("persistent error");
					}
					return healthyStatus("HealthyAnalyzer");
				});
				provider.setRetryDelaysForTest(20, 40, 80);
				providerRef.set(provider);
				frame.getContentPane().add(provider.getComponent());
				frame.pack();
				frame.setVisible(true);
				provider.programActivated(program);
			});

			AnalysisStatusProvider provider = providerRef.get();
			waitUntil(() -> provider.getReportText().contains("HealthyAnalyzer"),
				() -> "Expected automatic backoff retry to recover after transient error; got: " +
					provider.getReportText());
			assertTrue("Expected timer running after recovery", provider.isRefreshTimerRunning());

			mode.set(2);
			SwingUtilities.invokeAndWait(provider::retryRefresh);
			waitUntil(() -> provider.getReportText().contains("Click Retry to resume") &&
				!provider.isRefreshTimerRunning(),
				() -> "Expected exhausted retries to stop timer and display Retry hint; got: " +
					provider.getReportText());
			assertTrue("Retry button should be visible", provider.getRetryButton().isVisible());
			assertTrue("Retry button should be enabled", provider.getRetryButton().isEnabled());

			mode.set(1);
			SwingUtilities.invokeAndWait(() -> provider.getRetryButton().doClick());
			waitUntil(() -> provider.getReportText().contains("HealthyAnalyzer") &&
				provider.isRefreshTimerRunning(),
				() -> "Expected manual Retry to recover and restart timer; got: " +
					provider.getReportText());
		}
		finally {
			SwingUtilities.invokeAndWait(() -> {
				if (providerRef.get() != null) {
					providerRef.get().dispose();
				}
				frame.dispose();
			});
			builder.dispose();
		}
	}

	@Test
	public void inflightSampleRespectsHideSwitchAndDispose() throws Exception {
		ProgramBuilder builderA = new ProgramBuilder("StatusA", ProgramBuilder._TOY);
		ProgramBuilder builderB = new ProgramBuilder("StatusB", ProgramBuilder._TOY);
		JFrame frame = new JFrame("StatusSwitch");
		AtomicReference<AnalysisStatusProvider> providerRef = new AtomicReference<>();
		try {
			ProgramDB programA = builderA.getProgram();
			ProgramDB programB = builderB.getProgram();
			AutoAnalysisManager mgrA = AutoAnalysisManager.getAnalysisManager(programA);
			AutoAnalysisManager mgrB = AutoAnalysisManager.getAnalysisManager(programB);

			AtomicReference<CountDownLatch> enteredA = new AtomicReference<>(new CountDownLatch(1));
			AtomicReference<CountDownLatch> releaseA = new AtomicReference<>(new CountDownLatch(1));
			AtomicReference<CountDownLatch> enteredB = new AtomicReference<>(new CountDownLatch(1));
			AtomicReference<CountDownLatch> releaseB = new AtomicReference<>(new CountDownLatch(1));
			AtomicInteger aCalls = new AtomicInteger();

			SwingUtilities.invokeAndWait(() -> {
				AnalysisStatusProvider provider = new AnalysisStatusProvider(new TestTool(), "test", mgr -> {
					if (mgr == mgrA) {
						int call = aCalls.incrementAndGet();
						enteredA.get().countDown();
						try {
							releaseA.get().await(5, TimeUnit.SECONDS);
						}
						catch (InterruptedException e) {
							Thread.currentThread().interrupt();
						}
						return healthyStatus("ProgramA-" + call);
					}
					enteredB.get().countDown();
					try {
						releaseB.get().await(5, TimeUnit.SECONDS);
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					return healthyStatus("ProgramB-fresh");
				});
				provider.setRetryDelaysForTest(20, 40, 80);
				providerRef.set(provider);
				frame.getContentPane().add(provider.getComponent());
				frame.pack();
				frame.setVisible(true);
				provider.programActivated(programA);
			});

			AnalysisStatusProvider provider = providerRef.get();
			assertTrue(enteredA.get().await(5, TimeUnit.SECONDS));

			// (a) Hide frame while A sample 1 is in flight -> stale sample discarded, show triggers fresh sample 2
			SwingUtilities.invokeAndWait(() -> frame.setVisible(false));
			releaseA.get().countDown();
			waitUntil(() -> !provider.isRefreshTimerRunning(), () -> "Expected timer stopped when hidden");
			assertFalse("Stale hidden sample must not update report",
				provider.getReportText().contains("ProgramA-1"));

			enteredA.set(new CountDownLatch(1));
			releaseA.set(new CountDownLatch(1));
			SwingUtilities.invokeAndWait(() -> frame.setVisible(true));
			assertTrue(enteredA.get().await(5, TimeUnit.SECONDS));

			// (b) Switch to programB while A sample 2 is in flight -> A-2 discarded, B sample fetched & shown
			SwingUtilities.invokeAndWait(() -> provider.programActivated(programB));
			releaseA.get().countDown();
			releaseB.get().countDown();
			assertTrue(enteredB.get().await(5, TimeUnit.SECONDS));
			waitUntil(() -> provider.getReportText().contains("ProgramB-fresh"),
				() -> "Expected switched programB fresh sample; got: " + provider.getReportText());
			assertFalse("Stale A-2 sample must be discarded", provider.getReportText().contains("ProgramA-2"));

			// (c) Dispose while new sample is in flight -> timer stays stopped & report does not resurrect
			enteredB.set(new CountDownLatch(1));
			releaseB.set(new CountDownLatch(1));
			SwingUtilities.invokeAndWait(() -> provider.retryRefresh());
			assertTrue(enteredB.get().await(5, TimeUnit.SECONDS));
			SwingUtilities.invokeAndWait(provider::dispose);
			releaseB.get().countDown();
			SwingUtilities.invokeAndWait(() -> {
				assertFalse("Timer must remain stopped after dispose", provider.isRefreshTimerRunning());
			});
		}
		finally {
			SwingUtilities.invokeAndWait(() -> {
				frame.dispose();
			});
			builderA.dispose();
			builderB.dispose();
		}
	}
}
