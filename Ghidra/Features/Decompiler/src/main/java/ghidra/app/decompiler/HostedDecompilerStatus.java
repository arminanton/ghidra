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
package ghidra.app.decompiler;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonParser;

import ghidra.GhidraApplicationLayout;
import ghidra.GhidraLaunchable;
import ghidra.util.task.TaskMonitor;

/** Inspect a durable hosted script session without opening its Ghidra project. */
public final class HostedDecompilerStatus implements GhidraLaunchable {
	@Override
	public void launch(GhidraApplicationLayout layout, String[] arguments) throws Exception {
		if (arguments.length != 1) {
			throw new IllegalArgumentException("Usage: hostedStatus SESSION_DIRECTORY");
		}
		var result = read(Path.of(arguments[0]).toAbsolutePath().normalize());
		System.out.println(new GsonBuilder().setPrettyPrinting().create().toJson(result));
	}

	private static Map<String, Object> read(Path session) throws Exception {
		var gson = new GsonBuilder().create();
		var manifest = JsonParser.parseString(readSmall(session.resolve("session.json"))).getAsJsonObject();
		var identity = gson.fromJson(manifest.get("program"), FrozenProgramView.Identity.class);
		Path completed = session.resolve("completed.json");
		if (Files.isRegularFile(completed, LinkOption.NOFOLLOW_LINKS)) {
			var done = JsonParser.parseString(readSmall(completed)).getAsJsonObject();
			if (!identity.packedSha256().equals(done.get("frozenProgram").getAsString()) ||
				!digest(session.resolve("result.c")).equals(done.get("cSha256").getAsString()) ||
				!manifest.get("entry").equals(done.get("entry")) ||
				(done.has("documentSha256") &&
					(!digest(session.resolve("result.packed")).equals(done.get("documentSha256").getAsString()) ||
						!digest(session.resolve("result.callbacks")).equals(done.get("callbacksSha256").getAsString())))) {
				throw new IOException("Completed hosted function has an invalid result receipt");
			}
			var progress = HostedDecompilerSession.WorkerProgress.parse(done.get("progress"));
			progress.verifyBoundary(false, HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS, 0);
			return Map.of("state", "completed", "entry", manifest.get("entry").getAsString(), "lastObservedExecutedThrough", progress.workUnits(),
				"recoverableThrough", progress.workUnits(), "observedRedoUnits", 0,
				"workMayBeInFlight", false, "terminalProgress", progress);
		}
		List<Path> files;
		try (var entries = Files.list(session)) {
			files = entries.filter(p -> Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS))
					.sorted(Comparator.reverseOrder()).toList();
		}
		var ignored = new ArrayList<String>();
		Path base = null;
		HostedDecompilerSession.GenerationInfo info = null;
		for (Path p : files) {
			if (!p.getFileName().toString().matches("g-[0-9]{10}-[0-9a-f-]{36}") ||
					!Files.isRegularFile(p.resolve("committed.json"), LinkOption.NOFOLLOW_LINKS)) {
				continue;
			}
			try {
				info = HostedDecompilerSession.inspect(p, TaskMonitor.DUMMY);
				if (!identity.equals(info.program())) {
					throw new IOException("Frozen program mismatch");
				}
				base = p;
				break;
			}
			catch (IOException e) {
				ignored.add(p.getFileName().toString());
			}
		}
		if (base == null) {
			return Map.of("state", "no-committed-base", "entry", manifest.get("entry").getAsString(), "lastObservedExecutedThrough", 0,
				"recoverableThrough", 0, "observedRedoUnits", 0, "workMayBeInFlight", true,
				"unverifiedFiles", ignored);
		}
		long work = info.progress().workUnits();
		var best = new HostedDecompilerSession.IncrementalStatus(work, work, 0, true,
			info.progress().phase(), "compact-checkpoint", null, null);
		String prefix = "i-" + base.getFileName() + "-";
		for (Path attempt : files) {
			if (!attempt.getFileName().toString().startsWith(prefix)) {
				continue;
			}
			try {
				var observed = HostedDecompilerSession.incrementalStatus(base, attempt, TaskMonitor.DUMMY);
				if (observed.recoverableThrough() > best.recoverableThrough() ||
					(observed.recoverableThrough() == best.recoverableThrough() &&
						observed.lastObservedExecutedThrough() >= best.lastObservedExecutedThrough())) {
					best = observed;
				}
			}
			catch (IOException e) {
				ignored.add(attempt.getFileName().toString());
			}
		}
		var result = new LinkedHashMap<String, Object>();
		result.put("state", "recoverable");
		result.put("entry", manifest.get("entry").getAsString());
		result.put("base", base.getFileName().toString());
		result.put("lastObservedExecutedThrough", best.lastObservedExecutedThrough());
		result.put("recoverableThrough", best.recoverableThrough());
		result.put("observedRedoUnits", best.observedRedoUnits());
		result.put("workMayBeInFlight", best.workMayBeInFlight());
		result.put("phase", best.phase());
		result.put("observation", best.observation());
		result.put("publisherPid", best.publisherPid());
		result.put("observedAtEpochMillis", best.observedAtEpochMillis());
		result.put("unverifiedFiles", ignored);
		return result;
	}

	private static String digest(Path file) throws IOException {
		var digest = HostedQueryJournal.newDigest();
		try (var data = new java.security.DigestInputStream(
				Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS), digest)) {
			data.transferTo(java.io.OutputStream.nullOutputStream());
		}
		return HexFormat.of().formatHex(digest.digest());
	}

	private static String readSmall(Path file) throws IOException {
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 65536) {
			throw new IOException("Invalid session record " + file);
		}
		return Files.readString(file);
	}
}
