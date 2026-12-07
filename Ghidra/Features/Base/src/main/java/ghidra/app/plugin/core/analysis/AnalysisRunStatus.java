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

import java.util.List;
import java.util.Locale;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager.QueueCaptureResult;
import ghidra.app.util.importer.AnalysisProgressMonitor;
import ghidra.app.util.importer.AnalysisProgressMonitor.PhaseStatus;

/**
 * A live sample of native analysis work. Queue counts are callbacks. Pending and discovered
 * addresses are inputs offered to an analyzer and can recur in subsequent callbacks.
 * Outcome counters cover the manager's lifetime, with restored checkpoint totals shown separately.
 */
public record AnalysisRunStatus(boolean running, int queued, int suspended, ActiveTask active,
		List<Workload> workloads, long restoredReturnedTrue, long restoredReturnedFalse,
		AnalysisWorkInventory initialInventory, AnalysisWorkInventory currentInventory,
		String pendingContinuation, QueueCaptureResult checkpointInvalidReason) {

	public AnalysisRunStatus {
		workloads = List.copyOf(workloads);
	}

	/** Constructs a sample without a pending continuation. */
	public AnalysisRunStatus(boolean running, int queued, int suspended, ActiveTask active,
			List<Workload> workloads, long restoredReturnedTrue, long restoredReturnedFalse,
			AnalysisWorkInventory initialInventory, AnalysisWorkInventory currentInventory) {
		this(running, queued, suspended, active, workloads, restoredReturnedTrue, restoredReturnedFalse,
			initialInventory, currentInventory, null, null);
	}

	/**
	 * A callback currently assigned to the analysis thread. Phase is nullable until the monitor is
	 * attached. Input address counts are negative before the callback claims its address sets or
	 * when the command does not take address sets.
	 */
	public record ActiveTask(String name, int priority, long elapsedNanos, PhaseStatus phase,
			long inputAddedAddresses, long inputRemovedAddresses) {
	}

	/**
	 * Queue and outcome statistics for one analyzer or command. Address discovery counts each
	 * distinct address once while it is pending for its analyzer and add/remove operation.
	 * Pending address counts are negative for commands without address sets. Completed input
	 * measurements include only non-continuing callbacks that returned true or false.
	 */
	public record Workload(String name, int priority, int queued, long scheduled,
			long returnedTrue, long returnedFalse, long failed, long cancelled, long elapsedNanos,
			long pendingAddedAddresses, long pendingRemovedAddresses,
			long discoveredAddedAddresses, long discoveredRemovedAddresses,
			long completedInputAddresses, long completedAddressCallbacks,
			long completedAddressElapsedNanos, String lastEnqueueContext, long continuations) {
	}

	/** Returns an estimate for the portion of remaining work with comparable measurements. */
	public AnalysisWorkEstimate getWorkEstimate() {
		return AnalysisWorkEstimate.from(this);
	}

	/** Formats the live sample for native interactive and headless views. */
	public String toSummaryString() {
		StringBuilder text = new StringBuilder();
		append(text, "Analysis %s | %,d queued | %,d suspended%n",
			running ? "running" : "idle", queued, suspended);

		if (checkpointInvalidReason != null) {
			String message = checkpointInvalidReason == QueueCaptureResult.CALLBACK_CANCELLED
					? "A callback was interrupted." : "Queued work was discarded.";
			append(text, "Analysis incomplete. %s This state cannot be published as a checkpoint.%n",
				message);
		}
		if (pendingContinuation != null) {
			append(text, "Pending continuation: %s (before the regular queue)%n", pendingContinuation);
		}
		if (active != null) {
			append(text, "Active: %s (priority %d, %.1f s)%n", active.name(), active.priority(),
				active.elapsedNanos() * 1e-9);
			if (active.inputAddedAddresses() >= 0) {
				append(text, "  Input: %,d added addresses / %,d removed addresses%n",
					active.inputAddedAddresses(), active.inputRemovedAddresses());
			}
			appendPhase(text, active.phase());
		}
		if (restoredReturnedTrue != 0 || restoredReturnedFalse != 0) {
			append(text, "Restored callback outcomes: %,d true, %,d false%n",
				restoredReturnedTrue, restoredReturnedFalse);
		}
		if (initialInventory != null) {
			text.append(initialInventory.toDisplayString("Initial inventory")).append('\n');
		}
		if (currentInventory != null) {
			text.append(currentInventory.toDisplayString("Last inventory sample")).append('\n');
		}
		text.append(getWorkEstimate().toDisplayString());
		return text.toString();
	}

	/** Includes both the summary and the per-analyzer measurements in plain text. */
	public String toDisplayString() {
		StringBuilder text = new StringBuilder(toSummaryString()).append('\n');
		if (!workloads.isEmpty()) {
			text.append("Analyzer and command statistics (since opening this program)\n");
			for (Workload row : workloads) {
				append(text, "  %s [priority %d]: %,d scheduled, %,d queued, %,d true, %,d false, " +
					"%,d failed, %,d cancelled, %.1f s executed%n", row.name(), row.priority(),
					row.scheduled(), row.queued(), row.returnedTrue(), row.returnedFalse(),
					row.failed(), row.cancelled(), row.elapsedNanos() * 1e-9);
				if (row.continuations() != 0) {
					append(text, "    Cooperative continuations: %,d%n", row.continuations());
				}
				if (row.queued() > 0 && row.lastEnqueueContext() != null) {
					append(text, "    Last enqueue context: %s%n", row.lastEnqueueContext());
				}
				if (row.pendingAddedAddresses() > 0 || row.pendingRemovedAddresses() > 0 ||
					row.discoveredAddedAddresses() != 0 || row.discoveredRemovedAddresses() != 0) {
					append(text, "    Addresses (added / removed): %,d / %,d pending; %,d / %,d discovered%n",
						row.pendingAddedAddresses(), row.pendingRemovedAddresses(),
						row.discoveredAddedAddresses(), row.discoveredRemovedAddresses());
				}
			}
		}
		return text.toString();
	}

	private static void appendPhase(StringBuilder text, PhaseStatus phase) {
		if (phase == null) {
			return;
		}
		if (phase.message() != null && !phase.message().isEmpty()) {
			append(text, "  %s%n", phase.message());
		}
		if (phase.determinate()) {
			append(text, "  Phase: %,d / %,d (%.1f%%), %,d remaining; last change %.1f s ago%n",
				phase.completed(), phase.maximum(),
				AnalysisProgressMonitor.percentForDisplay(phase.completed(), phase.maximum()),
				phase.maximum() - phase.completed(), phase.nanosSinceChange() * 1e-9);
			if (phase.remainingSeconds() > 0) {
				append(text, "  Phase estimate: %.1f s remaining%n", phase.remainingSeconds());
			}
		}
		else {
			text.append("  Phase counter unavailable\n");
		}
	}

	private static void append(StringBuilder text, String format, Object... args) {
		text.append(String.format(Locale.ROOT, format, args));
	}
}
