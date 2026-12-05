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
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.zip.GZIPOutputStream;

import com.google.gson.stream.JsonWriter;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.Program;

/** Preserves the scheduler input before a callback can mutate the program or die. */
final class AnalysisWorkJournal {
	private static final java.util.concurrent.atomic.AtomicLong SEQUENCE = new java.util.concurrent.atomic.AtomicLong();

	static Path begin(String key, String analyzer, String operation, Program program, AddressSetView input) {
		String directory = System.getenv("GHIDRA_CHECKPOINT_JOURNAL");
		if (directory == null || !Boolean.getBoolean("ghidra.analysis.checkpoint")) {
			return null;
		}
		try {
			Path root = Files.createDirectories(Path.of(directory));
			String prefix = "work-%020d-".formatted(SEQUENCE.incrementAndGet());
			Path tmp = Files.createTempFile(root, prefix, ".tmp");
			try {
				try (var gzip = new GZIPOutputStream(Files.newOutputStream(tmp));
						var writer = new JsonWriter(new BufferedWriter(
							new OutputStreamWriter(gzip, StandardCharsets.UTF_8)))) {
					writer.beginObject();
					writer.name("program").value(program.getName());
					writer.name("analyzer").value(analyzer);
					writer.name("scheduler").value(key);
					writer.name("operation").value(operation);
					writer.name("addresses").value(input.getNumAddresses());
					writer.name("ranges").beginArray();
					for (AddressRange range : input.getAddressRanges()) {
						writer.beginArray();
						writer.value(range.getMinAddress().toString(true));
						writer.value(range.getMaxAddress().toString(true));
						writer.endArray();
					}
					writer.endArray().endObject();
				}
				Path active = root.resolve(tmp.getFileName().toString().replace(".tmp", ".active.gz"));
				return Files.move(tmp, active, StandardCopyOption.ATOMIC_MOVE);
			}
			finally {
				Files.deleteIfExists(tmp);
			}
		}
		catch (IOException e) {
			throw new UncheckedIOException("Could not journal analyzer input", e);
		}
	}

	static void finish(Path active, String outcome) {
		if (active == null) {
			return;
		}
		try {
			String name = active.getFileName().toString().replace(".active.gz", "." + outcome + ".gz");
			Files.move(active, active.resolveSibling(name), StandardCopyOption.ATOMIC_MOVE);
		}
		catch (IOException e) {
			throw new UncheckedIOException("Could not journal analyzer outcome", e);
		}
	}

	private AnalysisWorkJournal() {
	}
}
