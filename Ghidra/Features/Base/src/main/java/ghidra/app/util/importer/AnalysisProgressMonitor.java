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
package ghidra.app.util.importer;

import java.util.function.LongSupplier;

import ghidra.util.task.TaskMonitor;
import ghidra.util.task.WrappingTaskMonitor;

/** Records phase counters even when a headless caller supplies a cancellation-only monitor. */
public final class AnalysisProgressMonitor extends WrappingTaskMonitor implements AutoCloseable {
	private static final long MIN_SAMPLE_NANOS = 1_000_000_000L;
	private static final long STALE_PROGRESS_NANOS = 15_000_000_000L;
	private static final java.util.concurrent.ScheduledThreadPoolExecutor HEARTBEATS =
		new java.util.concurrent.ScheduledThreadPoolExecutor(1,
			Thread.ofPlatform().daemon().name("Analysis progress").factory());
	static {
		HEARTBEATS.setRemoveOnCancelPolicy(true);
	}

	private final java.util.concurrent.ScheduledFuture<?> heartbeat;
	private final LongSupplier nanoTime;
	private final Object phaseLock = new Object();

	private long maximum;
	private long completed;
	private long rateStart;
	private long rateStartCount;
	private long lastChange;
	private String message = "";
	private boolean indeterminate;

	public AnalysisProgressMonitor(String name, TaskMonitor delegate) {
		this(name, delegate, true);
	}

	/**
	 * Tracks live analyzer counters, optionally emitting a diagnostic heartbeat.
	 * @param name the analyzer or callback name
	 * @param delegate the caller's monitor
	 * @param reportHeartbeat whether to log timed thread and phase samples
	 */
	public AnalysisProgressMonitor(String name, TaskMonitor delegate, boolean reportHeartbeat) {
		this(name, delegate, System::nanoTime, reportHeartbeat);
	}

	AnalysisProgressMonitor(String name, TaskMonitor delegate, LongSupplier nanoTime) {
		this(name, delegate, nanoTime, true);
	}

	private AnalysisProgressMonitor(String name, TaskMonitor delegate, LongSupplier nanoTime,
			boolean reportHeartbeat) {
		super(delegate);
		this.nanoTime = nanoTime;
		long launch = nanoTime.getAsLong();
		lastChange = rateStart = launch;
		Thread worker = Thread.currentThread();
		heartbeat = reportHeartbeat ? HEARTBEATS.scheduleWithFixedDelay(() -> {
			StackTraceElement[] stack = worker.getStackTrace();
			if (stack.length > 0) {
				ghidra.util.Msg.info(this, "%s active for %.0fs, thread=%s, sampled at %s, %s"
						.formatted(name, (nanoTime.getAsLong() - launch) * 1e-9,
							worker.getState(), stack[0], snapshot()));
			}
		}, 10, 10, java.util.concurrent.TimeUnit.SECONDS) : null;
	}

	@Override
	public void close() {
		if (heartbeat != null) {
			heartbeat.cancel(false);
		}
	}

	@Override
	public synchronized void initialize(long max) {
		super.initialize(max);
		synchronized (phaseLock) {
			maximum = max;
			completed = 0;
			indeterminate = false;
			lastChange = nanoTime.getAsLong();
			resetRate(lastChange);
		}
	}

	@Override
	public synchronized void setMaximum(long max) {
		super.setMaximum(max);
		synchronized (phaseLock) {
			if (maximum != max) {
				maximum = max;
				resetRate(nanoTime.getAsLong());
			}
		}
	}

	@Override
	public synchronized void setIndeterminate(boolean value) {
		super.setIndeterminate(value);
		synchronized (phaseLock) {
			if (indeterminate != value) {
				indeterminate = value;
				resetRate(nanoTime.getAsLong());
			}
		}
	}

	@Override
	public synchronized void setMessage(String value) {
		super.setMessage(value);
		synchronized (phaseLock) {
			message = value;
		}
	}

	@Override
	public synchronized void setProgress(long value) {
		super.setProgress(value);
		synchronized (phaseLock) {
			recordProgress(value);
		}
	}

	@Override
	public synchronized void incrementProgress(long increment) {
		super.incrementProgress(increment);
		synchronized (phaseLock) {
			recordProgress(completed + increment);
		}
	}

	private void recordProgress(long value) {
		if (value == completed) {
			return;
		}
		boolean backwards = value < completed;
		completed = value;
		lastChange = nanoTime.getAsLong();
		if (backwards) {
			resetRate(lastChange);
		}
	}

	private void resetRate(long now) {
		rateStart = now;
		rateStartCount = completed;
	}

	/**
	 * Returns a percentage for one-decimal progress display, where rounding must not announce
	 * completion before all known units have finished.
	 * @param completed number of completed units, between zero and total
	 * @param total total scheduled units, greater than zero
	 * @return the percentage to display
	 */
	public static double percentForDisplay(long completed, long total) {
		return completed == total ? 100.0 : Math.min(99.9, 100.0 * completed / total);
	}

	/** Returns the original monitor for a nested scheduler callback with its own phase counters. */
	public TaskMonitor getWrappedMonitor() {
		return delegate;
	}

	/** Analyzer-reported phase counters. A nonpositive remaining time means no fresh estimate. */
	public record PhaseStatus(String message, long completed, long maximum, boolean determinate,
			long nanosSinceChange, double remainingSeconds) {
	}

	/** Returns the latest completed counter and a phase estimate when recent samples support it. */
	public PhaseStatus getPhaseStatus() {
		// The UI can sample this state even while the delegate's progress method is running.
		synchronized (phaseLock) {
			long now = nanoTime.getAsLong();
			boolean determinate =
				!indeterminate && maximum > 0 && completed >= 0 && completed <= maximum;
			return new PhaseStatus(message, completed, maximum, determinate, now - lastChange,
				determinate ? Math.max(0, remainingSeconds(now)) : 0);
		}
	}

	String snapshot() {
		PhaseStatus phase = getPhaseStatus();
		String progress = "phase progress unknown";
		if (phase.determinate()) {
			progress = "phase %d/%d (%.1f%%)".formatted(phase.completed(), phase.maximum(),
				percentForDisplay(phase.completed(), phase.maximum()));
			double eta = phase.remainingSeconds();
			if (eta > 0) {
				progress += eta < 0.1 ? ", phase ETA <0.1s" : ", phase ETA %.1fs".formatted(eta);
			}
		}
		return "%s, %s, last counter change %.1fs ago".formatted(phase.message(), progress,
			phase.nanosSinceChange() * 1e-9);
	}

	private double remainingSeconds(long now) {
		long elapsed = lastChange - rateStart;
		long idle = now - lastChange;
		if (elapsed < MIN_SAMPLE_NANOS || idle >= STALE_PROGRESS_NANOS || rateStartCount < 0 ||
			completed <= rateStartCount || completed >= maximum) {
			return 0;
		}
		// Sample only observed counter movement. If idle time has already consumed that
		// prediction, the old rate no longer supplies a useful remaining time.
		double predicted = elapsed * (double) (maximum - completed) / (completed - rateStartCount);
		return (predicted - idle) * 1e-9;
	}
}
