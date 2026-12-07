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

import ghidra.app.util.importer.AnalysisProgressMonitor;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class AnalysisTask extends BackgroundCommand<Program> {

	final AnalysisScheduler scheduler;
	private final MessageLog log;
	final CallbackInput resumedInput;
	volatile boolean cancelled;
	AddressSet activeAdded;
	private AddressSet requestedRemainder;
	CallbackInput nextInput;
	volatile InputSize input;
	volatile boolean discardPending;

	record InputSize(long added, long removed) {
	}

	record CallbackInput(AddressSet added, AddressSet removed, boolean resultSoFar) {
	}

	boolean requestRemainder(AddressSetView untouched) {
		if (activeAdded == null || requestedRemainder != null) {
			return false;
		}
		var requested = new AddressSet(untouched);
		// Require a strict subset. A continuation cannot repeat all of its input
		// or claim work from a later notification.
		if (requested.isEmpty() || !activeAdded.contains(requested) ||
			requested.contains(activeAdded)) {
			return false;
		}
		requestedRemainder = requested;
		return true;
	}

	boolean hasRequestedRemainder() {
		return requestedRemainder != null;
	}

	void prepareContinuation(AddressSet removeInput, boolean resultSoFar) {
		nextInput = new CallbackInput(requestedRemainder, removeInput, resultSoFar);
	}

	public AnalysisTask(AnalysisScheduler scheduler, MessageLog log) {
		this(scheduler, log, null);
	}

	AnalysisTask(AnalysisScheduler scheduler, MessageLog log, CallbackInput resumedInput) {
		super(scheduler.getName(), true, true, false);
		this.scheduler = scheduler;
		this.log = log;
		this.resumedInput = resumedInput;
	}

	boolean wasCancelled() {
		return cancelled;
	}

	@Override
	public boolean applyTo(Program program, TaskMonitor monitor) {
		cancelled = false;
		try {
			if (!Boolean.getBoolean("ghidra.analysis.trace")) {
				return scheduler.runAnalyzer(program, monitor, log, this);
			}
			long start = System.nanoTime();
			ghidra.util.Msg.info(this, "Starting " + scheduler.getName() + " on " + program.getName());
			try {
				if (monitor instanceof AnalysisProgressMonitor) {
					return scheduler.runAnalyzer(program, monitor, log, this);
				}
				try (var phase = new AnalysisProgressMonitor(scheduler.getName(), monitor)) {
					return scheduler.runAnalyzer(program, phase, log, this);
				}
			}
			finally {
				ghidra.util.Msg.info(this, "Leaving %s after %.3fs".formatted(
					scheduler.getName(), (System.nanoTime() - start) * 1e-9));
			}
		}
		catch (CancelledException e) {
			cancelled = true;
			return false;
		}
	}

	@Override
	public void dispose() {
		super.dispose();
		discardPending = true;
	}

}
