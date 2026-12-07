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
package ghidra.app.services;

import java.io.IOException;

import ghidra.program.model.listing.Program;

/**
 * Optional contract for an automatic analyzer with private state needed after a checkpoint.
 * State belongs to the analyzer instance for this program. A checkpoint still resumes at an
 * outermost scheduler boundary, with program changes recovered from the packed database.
 * <p>
 * Capture must be deterministic and side-effect free. The manager may capture the same state
 * more than once to confirm that publication is consistent. Hooks must finish synchronously and
 * must not change the program, schedule tasks, or rely on the original process remaining alive.
 * The analyzer owns its state format and validation.
 */
public interface AnalyzerCheckpointState extends Analyzer {
	/** Maximum size of one analyzer's encoded state. Store bulk analysis data in the program. */
	int MAX_STATE_BYTES = 1024 * 1024;

	/**
	 * Returns the positive schema version for this analyzer's state.
	 * Increment it for any incompatible change to the format or interpretation.
	 * @return the state schema version
	 */
	int getCheckpointStateVersion();

	/**
	 * Captures private state at a scheduler boundary.
	 * @param program the program being analyzed
	 * @return deterministic state bytes, an empty array if there is currently no private state,
	 * or null to defer publication if the state cannot yet be captured
	 * @throws IOException if capture fails
	 */
	byte[] captureCheckpointState(Program program) throws IOException;

	/**
	 * Indicates whether this analyzer can reconstruct equivalent state from a checkpoint's
	 * durable program database when an older checkpoint has no entry for it.
	 * @return true only when recovery without a payload is supported
	 */
	default boolean canRestoreWithoutCheckpointState() {
		return false;
	}

	/**
	 * Reconstructs private state from the durable program database for an older checkpoint
	 * that lacks a state entry for this analyzer. This does not replace validation of a
	 * payload that is present.
	 * @param program the restored program
	 * @throws IOException if the state cannot be reconstructed
	 */
	default void restoreWithoutCheckpointState(Program program) throws IOException {
		throw new IOException("Analyzer must implement reconstruction from the program database");
	}

	/**
	 * Restores private state after the analyzer is re-created and its normal options initialize.
	 * The queue invokes this method before dispatching restored work. Implementations should
	 * validate their entire payload before modifying private state.
	 * @param program the restored program
	 * @param state payload captured with the current schema version
	 * @throws IOException if the state cannot be restored
	 */
	void restoreCheckpointState(Program program, byte[] state) throws IOException;
}
