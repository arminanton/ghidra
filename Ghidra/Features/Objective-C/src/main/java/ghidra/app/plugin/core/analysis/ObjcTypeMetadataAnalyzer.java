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
import ghidra.app.util.bin.format.objc.AbstractObjcTypeMetadata;
import ghidra.app.util.bin.format.objc.objc1.Objc1Constants;
import ghidra.app.util.bin.format.objc.objc1.Objc1TypeMetadata;
import ghidra.app.util.bin.format.objc.objc2.Objc2Constants;
import ghidra.app.util.bin.format.objc.objc2.Objc2TypeMetadata;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * Discovers and marks up Objective-C type metadata records.
 *
 * <p>Checkpoint state tracks only the once-per-session completion marker ({@code 0x01}) while the
 * program database owns applied markup and {@link AbstractObjcTypeMetadata parser} resources remain
 * transient and are closed in {@link #analysisEnded(Program)}. Because Objective-C parsing/markup
 * logs recoverable per-record diagnostics best-effort, logged per-record errors can coexist with
 * {@code 0x01}, whereas a thrown failure or delivered {@link CancelledException} marks application
 * failed and withholds checkpoint state ({@code null}).
 */
public class ObjcTypeMetadataAnalyzer extends AbstractAnalyzer
		implements AnalyzerCheckpointState {
	private static final String NAME = "Objective-C Type Metadata Analyzer";
	private static final String DESCRIPTION = "Discovers Objective-C type metadata records.";

	private AbstractObjcTypeMetadata typeMetadata;
	private boolean metadataApplied;
	private boolean applicationFailed;

	public ObjcTypeMetadataAnalyzer() {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		setDefaultEnablement(true);
		setPriority(AnalysisPriority.FORMAT_ANALYSIS);
	}

	@Override
	public boolean canAnalyze(Program program) {
		return Objc1Constants.isObjectiveC(program) || Objc2Constants.isObjectiveC2(program);
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		if (metadataApplied || typeMetadata != null) {
			return true;
		}
		try {
			if (Objc1Constants.isObjectiveC(program)) {
				typeMetadata = new Objc1TypeMetadata(program, monitor, log);
			}
			else if (Objc2Constants.isObjectiveC2(program)) {
				typeMetadata = new Objc2TypeMetadata(program, monitor, log);
			}
			if (typeMetadata != null) {
				typeMetadata.applyTo();
				monitor.checkCancelled();
				metadataApplied = true;
				applicationFailed = false;
			}
			return true;
		}
		catch (CancelledException e) {
			applicationFailed = true;
			throw e;
		}
		catch (Exception e) {
			applicationFailed = true;
			log.appendException(e);
			return false;
		}
	}

	@Override
	public void analysisEnded(Program program) {
		try {
			if (typeMetadata != null) {
				typeMetadata.close();
			}
		}
		finally {
			typeMetadata = null;
			metadataApplied = false;
			applicationFailed = false;
		}
	}

	@Override
	public int getCheckpointStateVersion() {
		return 1;
	}

	/**
	 * Captures the 1-byte completion marker ({@code 0x01} once {@code added} completes under
	 * best-effort per-record markup semantics, or {@code 0x00} before completion), returning
	 * {@code null} when analysis threw an exception or was cancelled.
	 */
	@Override
	public byte[] captureCheckpointState(Program program) {
		// The database owns the markup. The parser graph and reader resources are transient.
		return applicationFailed ? null : new byte[] { (byte) (metadataApplied ? 1 : 0) };
	}

	@Override
	public void restoreCheckpointState(Program program, byte[] state) throws IOException {
		if (state.length != 1 || (state[0] != 0 && state[0] != 1)) {
			throw new IOException("Invalid Objective-C metadata checkpoint");
		}
		if (typeMetadata != null) {
			throw new IOException("Cannot restore over an active Objective-C metadata parser");
		}
		metadataApplied = state[0] == 1;
		applicationFailed = false;
	}
}
