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

import ghidra.app.services.Analyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class AnalysisScheduler {
	private AutoAnalysisManager analysisMgr;
	private Analyzer analyzer;
	final String checkpointKey;
	private AddressSet removeSet;
	private AddressSet addSet;

	private boolean defaultEnablement;
	private boolean enabled;
	private boolean scheduled;

	AnalysisScheduler(AutoAnalysisManager analysisMgr, Analyzer analyzer) {
		this.analysisMgr = analysisMgr;
		this.analyzer = analyzer;
		checkpointKey = analyzer.getClass().getName() + "|" + analyzer.getAnalysisType().getName() + "|" + analyzer.getName();
		if (analyzer.getName().indexOf('.') >= 0) {
			// Use of period will cause analyzer not to appear in options panel
			throw new IllegalArgumentException("Analyzer name may not contain a period: " +
				analyzer.getName());
		}
		defaultEnablement = getDefaultEnablement();
		enabled = defaultEnablement;
		removeSet = new AddressSet();
		addSet = new AddressSet();
	}

	private boolean getDefaultEnablement() {
		Program program = analysisMgr.getProgram();
		boolean defaultEnable = analyzer.getDefaultEnablement(program);
		boolean override = getEnableOverride(defaultEnable);
		if (defaultEnable != override) {
			Msg.warn(AnalysisScheduler.class,
				"Analyzer \'" + analyzer.getName() + "\' for " + program.getName() + " " +
					(override ? "enabled" : "disabled") + " by PSPEC file override");
			defaultEnable = override;
		}
		return defaultEnable;
	}

	synchronized void schedule() {
		// if not scheduled right now, schedule it
		if (!scheduled && (!addSet.isEmpty() || !removeSet.isEmpty())) {
			analysisMgr.schedule(new AnalysisTask(this, analysisMgr.getMessageLog()),
				getPriority());
			scheduled = true;
		}
	}

	synchronized void added(AddressSetView set) {
		if (!enabled) {
			return;
		}

		addSet.add(set);

		schedule();
	}

	synchronized void added(Address addr) {
		if (!enabled) {
			return;
		}

		addSet.add(addr);

		schedule();
	}

	synchronized void removed(AddressSetView set) {
		if (!enabled) {
			return;
		}

		removeSet.add(set);

		schedule();
	}

	synchronized void removed(Address addr) {
		if (!enabled) {
			return;
		}

		removeSet.add(addr);

		schedule();
	}

	synchronized void writePending(java.io.DataOutputStream out) throws java.io.IOException {
		AnalysisQueueSnapshot.writeRanges(out, addSet);
		AnalysisQueueSnapshot.writeRanges(out, removeSet);
	}

	synchronized void restorePending(AddressSet added, AddressSet removed) throws java.io.IOException {
		if (!enabled || scheduled || !addSet.isEmpty() || !removeSet.isEmpty()) {
			throw new java.io.IOException("Scheduler state changed for " + getName());
		}
		addSet = added;
		removeSet = removed;
		schedule();
	}

	Analyzer getAnalyzer() {
		return analyzer;
	}

	private AddressSet getAddedAddressSet() {
		AddressSet oldSet = addSet;
		addSet = new AddressSet();
		return oldSet;
	}

	private AddressSet getRemovedAddressSet() {
		AddressSet oldSet = removeSet;
		removeSet = new AddressSet();
		return oldSet;
	}

	public void optionsChanged(Options options) {
		enabled = options.getBoolean(analyzer.getName(), defaultEnablement);
		analyzer.optionsChanged(options.getOptions(analyzer.getName()), analysisMgr.getProgram());
	}

	public void registerOptions(Options options) {
		Options analyzerOptions = options.getOptions(analyzer.getName());
		options.registerOption(analyzer.getName(), defaultEnablement, null,
			analyzer.getDescription());
		analyzer.registerOptions(analyzerOptions, analysisMgr.getProgram());
	}

	private boolean getEnableOverride(boolean defaultEnable) {
		Language language = analysisMgr.getProgram().getLanguage();

		// get the overall disable property
		boolean allOverriden = false;
		if (language.hasProperty("DisableAllAnalyzers")) {
			allOverriden = true;
		}
		boolean overrideEnable = defaultEnable;
		// let individual analyzers be turned off or on
		String propertyName = "Analyzers." + analyzer.getName();
		if (language.hasProperty(propertyName)) {
			overrideEnable = language.getPropertyAsBoolean(propertyName, defaultEnable);
		}
		else if (allOverriden) {
			overrideEnable = false;
		}

		return overrideEnable;
	}

	public int getPriority() {
		return analyzer.getPriority().priority();
	}

	public String getName() {
		return analyzer.getName();
	}

	public boolean runAnalyzer(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		AddressSetView saveAddSet;
		AddressSetView saveRemoveSet;

		synchronized (this) {
			saveAddSet = getAddedAddressSet();
			saveRemoveSet = getRemovedAddressSet();
			scheduled = false;
		}

		if (Boolean.getBoolean("ghidra.analysis.trace")) {
			ghidra.util.Msg.info(this, "%s scheduled: added=%d addresses (%d ranges), removed=%d addresses"
					.formatted(analyzer.getName(), saveAddSet.getNumAddresses(),
						saveAddSet.getNumAddressRanges(), saveRemoveSet.getNumAddresses()));
		}
		monitor.setMessage(analyzer.getName());
		monitor.setProgress(0);
		boolean result = false;
		if (!saveAddSet.isEmpty()) {
			var record = AnalysisWorkJournal.begin(checkpointKey, getName(), "added", program, saveAddSet);
			try {
				boolean value = analyzer.added(program, saveAddSet, monitor, log);
				AnalysisWorkJournal.finish(record, value ? "returned-true" : "returned-false");
				result |= value;
			}
			catch (CancelledException e) {
				AnalysisWorkJournal.finish(record, "cancelled");
				throw e;
			}
			catch (RuntimeException e) {
				AnalysisWorkJournal.finish(record, "exception");
				reportFailure("added", saveAddSet, e);
				if (!saveRemoveSet.isEmpty()) {
					var deferred = AnalysisWorkJournal.begin(checkpointKey, getName(), "removed", program, saveRemoveSet);
					AnalysisWorkJournal.finish(deferred, "deferred");
					reportFailure("pending-removed", saveRemoveSet, e);
				}
				throw e;
			}
		}

		if (!saveRemoveSet.isEmpty()) {
			var record = AnalysisWorkJournal.begin(checkpointKey, getName(), "removed", program, saveRemoveSet);
			try {
				boolean value = analyzer.removed(program, saveRemoveSet, monitor, log);
				AnalysisWorkJournal.finish(record, value ? "returned-true" : "returned-false");
				result |= value;
			}
			catch (CancelledException e) {
				AnalysisWorkJournal.finish(record, "cancelled");
				throw e;
			}
			catch (RuntimeException e) {
				AnalysisWorkJournal.finish(record, "exception");
				reportFailure("removed", saveRemoveSet, e);
				throw e;
			}
		}

		return result;
	}

	private void reportFailure(String operation, AddressSetView input, RuntimeException cause) {
		if (!Boolean.getBoolean("ghidra.analysis.checkpoint")) {
			return;
		}
		Msg.error(this, "CHECKPOINT_ANALYZER_FAILURE task=%s operation=%s inputRanges=%d reason=%s"
				.formatted(analyzer.getName(), operation, input.getNumAddressRanges(), cause));
		for (AddressRange range : input.getAddressRanges()) {
			Msg.info(this, "CHECKPOINT_ANALYZER_INPUT task=%s operation=%s from=%s to=%s"
					.formatted(analyzer.getName(), operation, range.getMinAddress(), range.getMaxAddress()));
		}
	}

	/**
	 * Notify this analyzer that a run has been canceled.
	 */
	public void runCanceled() {
		// throw away saved up address sets to be analyzed
		getAddedAddressSet();
		getRemovedAddressSet();
		scheduled = false;
	}

	@Override
	public String toString() {
		return analyzer.getName();
	}
}
