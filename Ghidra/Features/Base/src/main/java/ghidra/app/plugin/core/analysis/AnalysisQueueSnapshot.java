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

import ghidra.framework.cmd.BackgroundCommand;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;

/** Encodes only ordinary scheduled analyzer inputs. Other command types defer the checkpoint. */
final class AnalysisQueueSnapshot {
	private static final String FORMAT = "Ghidra analysis queue 3";

	static boolean write(Path path, Program program, List<BackgroundCommand<Program>> pending,
			AddressSetView protectedLocations, long returnedTrue, long returnedFalse) throws IOException {
		if (pending.isEmpty() || pending.stream().anyMatch(c -> c.getClass() != AnalysisTask.class)) {
			return false;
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
		}
		return true;
	}

	record Restored(AddressSet protectedLocations, long returnedTrue, long returnedFalse) {}

	static Restored restore(Path path, Program program, Map<String, AnalysisScheduler> schedulers)
			throws IOException {
		try (var in = new DataInputStream(new BufferedInputStream(
				new GZIPInputStream(Files.newInputStream(path))))) {
			if (!FORMAT.equals(in.readUTF()) || !in.readUTF().equals(program.getExecutableSHA256()) ||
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
			for (int i = 0; i < count; i++) {
				String name = in.readUTF();
				var scheduler = schedulers.remove(name);
				if (scheduler == null || scheduler.getPriority() != in.readInt()) {
					throw new IOException("Missing or reordered analyzer " + name);
				}
				scheduler.restorePending(readRanges(in, program), readRanges(in, program));
			}
			if (in.read() != -1) {
				throw new IOException("Unexpected trailing queue data");
			}
			return new Restored(protectedLocations, returnedTrue, returnedFalse);
		}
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
