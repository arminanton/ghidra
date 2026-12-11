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

import java.io.IOException;

import ghidra.app.services.*;
import ghidra.app.util.bin.format.swift.SwiftTypeMetadata;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.sourcelanguage.SwiftSourceLanguage;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Discovers Swift type metadata records and persists the analyzer&apos;s once-per-program execution
 * sentinel across checkpoints.
 *
 * <p>Because {@link SwiftTypeMetadata} parses and marks up sections on a best-effort basis,
 * individually logged per-record errors can coexist with a completed {@code 0x01} checkpoint
 * sentinel. Any thrown {@link IOException} or {@link CancelledException} marks the attempt as failed,
 * withholds the checkpoint payload ({@code null}), and discards the temporary parser object.
 */
public class SwiftTypeMetadataAnalyzer extends AbstractAnalyzer
		implements AnalyzerCheckpointState {

	private static final String NAME = "Swift Type Metadata Analyzer";
	private static final String DESCRIPTION = "Discovers Swift type metadata records.";

	private boolean markupAttempted;
	private boolean metadataApplied;
	private boolean applicationFailed;

	public SwiftTypeMetadataAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return program.getSourceLanguageIDs().contains(SwiftSourceLanguage.SWIFT_ID);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		if (markupAttempted) {
			return true;
		}
		try {
			applicationFailed = true;
			var typeMetadata = new SwiftTypeMetadata(program, monitor, log);
			markupAttempted = true;
			typeMetadata.markup();
			monitor.checkCancelled();
			metadataApplied = true;
			applicationFailed = false;
		}
		catch (IOException e) {
			log.appendException(e);
			return false;
		}
		return true;
	}

	@Override
	public void analysisEnded(Program program) {
		markupAttempted = false;
		metadataApplied = false;
		applicationFailed = false;
	}

	@Override
	public int getCheckpointStateVersion() {
		return 1;
	}

	/**
	 * Captures the 1-byte once-per-session completion marker ({@code 0x01} after completed
	 * best-effort markup, or {@code 0x00} before completion), returning {@code null} when an analysis
	 * attempt threw or was cancelled.
	 */
	@Override
	public byte[] captureCheckpointState(Program program) {
		// The database owns the markup. Only the once-per-session state needs to be restored.
		return applicationFailed ? null : new byte[] { (byte) (metadataApplied ? 1 : 0) };
	}

	/**
	 * Restores the 1-byte checkpoint sentinel before the analyzer runs in a reopened program,
	 * rejecting malformed payloads or attempts to restore after analysis/restore already ran.
	 */
	@Override
	public void restoreCheckpointState(Program program, byte[] state) throws IOException {
		if (state.length != 1 || (state[0] != 0 && state[0] != 1)) {
			throw new IOException("Invalid Swift metadata checkpoint");
		}
		if (metadataApplied || markupAttempted) {
			throw new IOException("Cannot restore over active Swift metadata state");
		}
		metadataApplied = state[0] == 1;
		markupAttempted = metadataApplied;
		applicationFailed = false;
	}
}
