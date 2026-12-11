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

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;

import ghidra.app.services.AnalyzerCheckpointState;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;

/** Encodes ordinary scheduled analyzer inputs and explicitly contributed private analyzer state. */
final class AnalysisQueueSnapshot {
	private static final String LEGACY_FORMAT = "Ghidra analysis queue 3";
	private static final String FORMAT = "Ghidra analysis queue 4";

	private record Pending(AnalysisScheduler scheduler, AddressSet added, AddressSet removed) {}

	private record AnalyzerState(int version, byte[] payload) {}


	static boolean write(Path path, Program program, List<BackgroundCommand<Program>> pending,
			Map<String, AnalysisScheduler> schedulers, AddressSetView protectedLocations,
			long returnedTrue, long returnedFalse) throws IOException {
		if (pending.isEmpty() || pending.stream().anyMatch(c -> c.getClass() != AnalysisTask.class)) {
			return false;
		}
		var states = new TreeMap<String, AnalyzerState>();
		for (var entry : participants(schedulers).entrySet()) {
			var analyzer = entry.getValue();
			int version = analyzer.getCheckpointStateVersion();
			byte[] payload = analyzer.captureCheckpointState(program);
			if (payload == null) {
				return false;
			}
			if (version <= 0 || payload.length > AnalyzerCheckpointState.MAX_STATE_BYTES) {
				throw new IOException("Invalid checkpoint state version or size for " + entry.getKey());
			}
			states.put(entry.getKey(), new AnalyzerState(version, payload.clone()));
		}
		try (var out = new DataOutputStream(new BufferedOutputStream(
				new GZIPOutputStream(Files.newOutputStream(path))))) {
			out.writeUTF(FORMAT);
			out.writeUTF(program.getExecutableSHA256());
			out.writeUTF(program.getLanguageID().toString());
			out.writeLong(returnedTrue);
			out.writeLong(returnedFalse);
			writeRanges(out, protectedLocations);
			out.writeInt(pending.size());
			for (var command : pending) {
				var scheduler = ((AnalysisTask) command).scheduler;
				out.writeUTF(scheduler.checkpointKey);
				out.writeInt(scheduler.getPriority());
				scheduler.writePending(out);
			}
			out.writeInt(states.size());
			for (var entry : states.entrySet()) {
				out.writeUTF(entry.getKey());
				var state = entry.getValue();
				out.writeInt(state.version());
				out.writeInt(state.payload().length);
				out.write(state.payload());
			}
		}
		return true;
	}

	record Restored(AddressSet protectedLocations, long returnedTrue, long returnedFalse,
			int participatingAnalyzers) {}

	/**
	 * Restores queue framing, pending tasks, and participant analyzer private state.
	 * <p>
	 * Participant {@link AnalyzerCheckpointState#restoreCheckpointState(Program, byte[])} hooks
	 * execute sequentially. If a later participant throws {@link IOException}, earlier participants
	 * and {@code program} may already be partially mutated; callers must discard the partially
	 * restored {@link Program} and {@link AutoAnalysisManager} and retry into a fresh destination
	 * program from the last verified snapshot.
	 */
	static Restored restore(Path path, Program program, Map<String, AnalysisScheduler> schedulers)
			throws IOException {
		try (var in = new DataInputStream(new BufferedInputStream(
				new GZIPInputStream(Files.newInputStream(path))))) {
			String format = in.readUTF();
			if ((!FORMAT.equals(format) && !LEGACY_FORMAT.equals(format)) ||
				!in.readUTF().equals(program.getExecutableSHA256()) ||
				!in.readUTF().equals(program.getLanguageID().toString())) {
				throw new IOException("Incompatible queue or program identity");
			}
			long returnedTrue = in.readLong(), returnedFalse = in.readLong();
			if (returnedTrue < 0 || returnedFalse < 0) {
				throw new IOException("Invalid scheduler counters");
			}
			var protectedLocations = readRanges(in, program);
			int count = in.readInt();
			if (count <= 0 || count > schedulers.size()) {
				throw new IOException("Invalid scheduler count " + count);
			}
			var pending = new ArrayList<Pending>(count);
			var seen = new HashSet<String>();
			for (int i = 0; i < count; i++) {
				String name = in.readUTF();
				int priority = in.readInt();
				var scheduler = schedulers.get(name);
				if (!seen.add(name) || scheduler == null || scheduler.getPriority() != priority) {
					throw new IOException("Missing, duplicate, or reordered analyzer " + name);
				}
				pending.add(new Pending(scheduler, readRanges(in, program), readRanges(in, program)));
			}
			var participants = participants(schedulers);
			var states = readStates(in, format, participants);
			if (in.read() != -1) {
				throw new IOException("Unexpected trailing queue data");
			}
			for (var entry : states.entrySet()) {
				participants.get(entry.getKey()).restoreCheckpointState(program, entry.getValue());
			}
			for (var task : pending) {
				task.scheduler().restorePending(task.added(), task.removed());
			}
			return new Restored(protectedLocations, returnedTrue, returnedFalse, participants.size());
		}
	}

	private static Map<String, byte[]> readStates(DataInputStream in, String format,
			Map<String, AnalyzerCheckpointState> participants) throws IOException {
		int count = LEGACY_FORMAT.equals(format) ? 0 : in.readInt();
		if (count != participants.size()) {
			throw new IOException("Checkpoint participants changed or their private state is missing");
		}
		var states = new TreeMap<String, byte[]>();
		for (int i = 0; i < count; i++) {
			String key = in.readUTF();
			int version = in.readInt();
			int length = in.readInt();
			var analyzer = participants.get(key);
			if (analyzer == null || states.containsKey(key)) {
				throw new IOException("Missing or duplicate checkpoint participant " + key);
			}
			if (version <= 0 || version != analyzer.getCheckpointStateVersion()) {
				throw new IOException("Incompatible checkpoint state version for " + key);
			}
			if (length < 0 || length > AnalyzerCheckpointState.MAX_STATE_BYTES) {
				throw new IOException("Invalid checkpoint state size for " + key);
			}
			byte[] payload = new byte[length];
			in.readFully(payload);
			states.put(key, payload);
		}
		return states;
	}

	private static Map<String, AnalyzerCheckpointState> participants(
			Map<String, AnalysisScheduler> schedulers) {
		var participants = new TreeMap<String, AnalyzerCheckpointState>();
		for (var entry : schedulers.entrySet()) {
			if (entry.getValue().getAnalyzer() instanceof AnalyzerCheckpointState analyzer) {
				participants.put(entry.getKey(), analyzer);
			}
		}
		return participants;
	}

	static void writeRanges(DataOutputStream out, AddressSetView set) throws IOException {
		out.writeInt(set.getNumAddressRanges());
		for (var range : set.getAddressRanges()) {
			out.writeUTF(range.getMinAddress().toString(true));
			out.writeUTF(range.getMaxAddress().toString(true));
		}
	}

	private static AddressSet readRanges(DataInputStream in, Program program) throws IOException {
		int count = in.readInt();
		if (count < 0) {
			throw new IOException("Invalid range count " + count);
		}
		var result = new AddressSet();
		for (int i = 0; i < count; i++) {
			var start = program.getAddressFactory().getAddress(in.readUTF());
			var end = program.getAddressFactory().getAddress(in.readUTF());
			if (start == null || end == null) {
				throw new IOException("Unknown address in pending queue");
			}
			result.addRange(start, end);
		}
		return result;
	}

	private AnalysisQueueSnapshot() {
	}
}
