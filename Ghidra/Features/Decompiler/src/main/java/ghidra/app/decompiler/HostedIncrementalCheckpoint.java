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

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;

import ghidra.util.task.TaskMonitor;

/** Couples a published worker delta with the exact durable callback prefix before sending ACK. */
final class HostedIncrementalCheckpoint implements AutoCloseable {
	private static final String CALLBACKS = "callback-suffix";
	private static final String BASE = "base.sha256";
	private static final String LIVE = "live-progress.json";
	private static final int DELTA_HEADER = 216;
	private static final int CHECKSUM_OFFSET = 184;
	private static final Gson JSON = new Gson();
	private static final long MAX_SUFFIX = 80L * 1024 * 1024;
	private static final long MAX_DELTA = 512L * 1024 * 1024 + 65536;
	private static final String[] PHASES = {
		"rule", "flow-instruction", "heritage-varnode", "term-operand", "heritage-phi-range"
	};

	record Commit(long workUnits, long ruleAttempts, long earlyRemovals, String phase,
			long callbackBytes, int callbackCount, String callbackHash, String deltaHash, String parent) {}

	record Observation(long executedThrough, long recoverableThrough, String phase,
			String stage, long publisherPid, long observedAtEpochMillis) {}

	private final Path directory;
	private final TaskMonitor monitor;
	private final FileChannel callbacks;
	private final int baseCount;
	private int callbackCount;
	private long workUnits;
	private long ruleAttempts;
	private long removals;
	private String parent;
	private String callbackHash = HexFormat.of().formatHex(HostedQueryJournal.newDigest().digest());

	HostedIncrementalCheckpoint(Path directory, String baseHash,
			HostedDecompilerSession.WorkerProgress baseProgress, int baseCount, TaskMonitor monitor)
			throws IOException {
		this.directory = directory;
		this.monitor = monitor;
		this.baseCount = this.callbackCount = baseCount;
		workUnits = baseProgress.workUnits();
		ruleAttempts = baseProgress.ruleAttempts();
		removals = baseProgress.earlyRemovals();
		parent = baseHash;
		publish(directory, BASE, baseHash);
		callbacks = FileChannel.open(directory.resolve(CALLBACKS), StandardOpenOption.WRITE,
			StandardOpenOption.CREATE_NEW);
		try {
			callbacks.force(true);
			forceDirectory(directory);
		}
		catch (IOException e) {
			callbacks.close();
			throw e;
		}
	}

	void commit(InputStream message, HostedQueryJournal journal) throws IOException {
		var data = new DataInputStream(message);
		long work = Integer.toUnsignedLong(data.readInt());
		long rules = Integer.toUnsignedLong(data.readInt());
		long effects = Integer.toUnsignedLong(data.readInt());
		int phase = data.readInt();
		if (work != workUnits + 1 || rules < ruleAttempts || effects < removals ||
			phase < 0 || phase >= PHASES.length) {
			throw new IOException("Invalid incremental worker boundary");
		}
		try {
			monitor.checkCancelled();
		}
		catch (ghidra.util.exception.CancelledException e) {
			throw new InterruptedIOException("Incremental hosted checkpoint cancelled");
		}
		observe(work, workUnits, phase, "publishing");
		String deltaHash = digest(delta(directory, work), -1, MAX_DELTA);
		if (journal.count() != callbackCount) {
			journal.appendRecords(Channels.newOutputStream(callbacks), callbackCount);
			callbacks.force(true);
			callbackCount = journal.count();
			callbackHash = digest(directory.resolve(CALLBACKS), callbacks.position(), MAX_SUFFIX);
		}
		Commit commit = new Commit(work, rules, effects, PHASES[phase], callbacks.position(),
			callbackCount - baseCount, callbackHash, deltaHash, parent);
		parent = hashBytes(publish(directory, marker(work), JSON.toJson(commit) + "\n"));
		workUnits = work;
		ruleAttempts = rules;
		removals = effects;
		observe(workUnits, workUnits, phase, "committed");
	}

	private void observe(long executed, long durable, int phase, String stage) throws IOException {
		Path temp = Files.createTempFile(directory, ".hosted-live-", ".pending");
		try {
			var observation = new Observation(executed, durable, PHASES[phase], stage,
				ProcessHandle.current().pid(), System.currentTimeMillis());
			Files.writeString(temp, JSON.toJson(observation) + "\n");
			// Informational only. The commit and delta are the source of recovery truth.
			Files.move(temp, directory.resolve(LIVE), StandardCopyOption.ATOMIC_MOVE,
				StandardCopyOption.REPLACE_EXISTING);
		}
		finally {
			Files.deleteIfExists(temp);
		}
		monitor.setMessage("Decompile executed through " + executed + ", recoverable through " +
			durable + ", at least " + (executed - durable) + " work units may replay");
	}

	static Observation readObservation(Path directory) throws IOException {
		Path path = directory.resolve(LIVE);
		if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > 4096) {
			return null;
		}
		Observation observed;
		try {
			observed = JSON.fromJson(Files.readString(path), Observation.class);
		}
		catch (JsonParseException e) {
			return null;
		}
		if (observed == null || observed.executedThrough() < observed.recoverableThrough() ||
			observed.executedThrough() - observed.recoverableThrough() > 1 ||
			observed.recoverableThrough() < 0 || observed.executedThrough() > 0xffffffffL ||
			observed.publisherPid() <= 0 || observed.observedAtEpochMillis() <= 0 || !isPhase(observed.phase()) ||
			!("publishing".equals(observed.stage()) || "committed".equals(observed.stage()))) {
			return null;
		}
		return observed;
	}

	/**
	 * Evidence that the worker reached exactly one further boundary. It may have died after
	 * syncing its delta and before notifying Java. The record does not commit the callback prefix.
	 */
	static String uncommittedPhase(Path directory, String nativeBaseHash, long firstWork,
			long recoverable, long expectedRules, long expectedRemovals) throws IOException {
		long next = recoverable + 1;
		if (next > 0xffffffffL) {
			return null;
		}
		Path file = delta(directory, next);
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) ||
				Files.size(file) < DELTA_HEADER || Files.size(file) > MAX_DELTA) {
			return null;
		}
		byte[] baseHash = HexFormat.of().parseHex(nativeBaseHash);
		byte[] predecessor = baseHash;
		if (next != firstWork) {
			Path previous = delta(directory, recoverable);
			if (!Files.isRegularFile(previous, LinkOption.NOFOLLOW_LINKS)) {
				return null;
			}
			try (var input = Files.newInputStream(previous, LinkOption.NOFOLLOW_LINKS)) {
				input.skipNBytes(CHECKSUM_OFFSET);
				predecessor = input.readNBytes(32);
			}
		}
		try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
			byte[] header = input.readNBytes(DELTA_HEADER);
			if (header.length != DELTA_HEADER || !new String(header, 0, 8, StandardCharsets.US_ASCII)
					.equals("GHDELTA1") || !new String(header, 80, 8, StandardCharsets.US_ASCII)
					.equals("GHWASM04") || !MessageDigest.isEqual(baseHash,
						java.util.Arrays.copyOfRange(header, 8, 40)) ||
						!MessageDigest.isEqual(predecessor, java.util.Arrays.copyOfRange(header, 40, 72))) {
				return null;
			}
			var values = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
			long bytes = Integer.toUnsignedLong(values.getInt(152));
			long rules = Integer.toUnsignedLong(values.getInt(160));
			long removals = Integer.toUnsignedLong(values.getInt(172));
			int phase = values.getInt(180);
			int compact = values.getInt(72);
			long pages = Integer.toUnsignedLong(values.getInt(76));
			if (Integer.toUnsignedLong(values.getInt(176)) != next || values.getInt(168) != 2 ||
				rules < expectedRules || rules > next || removals < expectedRemovals ||
				bytes < 65536 || bytes > (512L << 20) || bytes % 65536 != 0 ||
				phase < 0 || phase >= PHASES.length ||
				!((compact == 1 && pages == 0 && Files.size(file) == DELTA_HEADER + bytes) ||
				  (compact == 0 && pages <= bytes / 4096 && Files.size(file) == DELTA_HEADER + pages * 4100))) {
				return null;
			}
			var digest = HostedQueryJournal.newDigest();
			digest.update(header, 0, CHECKSUM_OFFSET);
			try (var payload = new java.security.DigestInputStream(input, digest)) {
				payload.transferTo(OutputStream.nullOutputStream());
			}
			return MessageDigest.isEqual(digest.digest(),
				java.util.Arrays.copyOfRange(header, CHECKSUM_OFFSET, DELTA_HEADER)) ? PHASES[phase] : null;
		}
	}

	@Override
	public void close() throws IOException {
		callbacks.close();
	}

	/**
	 * Recover the newest contiguous committed prefix. A journal record or worker delta can exist
	 * without its host commit marker when the writer died. Such files cannot advance recovery.
	 */
	static Commit recover(Path directory, String baseHash, HostedDecompilerSession.WorkerProgress base,
			HostedQueryJournal journal, TaskMonitor monitor)
			throws IOException, ghidra.util.exception.CancelledException {
		Path baseFile = directory.resolve(BASE);
		if (!Files.isRegularFile(baseFile, LinkOption.NOFOLLOW_LINKS) || Files.size(baseFile) != 64 ||
			!baseHash.equals(Files.readString(baseFile))) {
			throw new IOException("Incremental checkpoint belongs to a different compact base");
		}
		Commit latest = null;
		String parent = baseHash;
		Path callbacks = directory.resolve(CALLBACKS);
		for (long work = base.workUnits() + 1; work <= 0xffffffffL; work++) {
			monitor.checkCancelled();
			Path marker = directory.resolve(marker(work));
			if (!Files.isRegularFile(marker, LinkOption.NOFOLLOW_LINKS) || Files.size(marker) > 4096) {
				break;
			}
			byte[] bytes = Files.readAllBytes(marker);
			Commit current;
			try {
				current = JSON.fromJson(new String(bytes, StandardCharsets.UTF_8), Commit.class);
			}
			catch (JsonParseException e) {
				break;
			}
			if (current == null || current.workUnits() != work || !parent.equals(current.parent()) ||
				current.ruleAttempts() < (latest == null ? base.ruleAttempts() : latest.ruleAttempts()) ||
				current.earlyRemovals() < (latest == null ? base.earlyRemovals() : latest.earlyRemovals()) ||
				current.callbackBytes() < (latest == null ? 0 : latest.callbackBytes()) ||
				current.callbackCount() < (latest == null ? 0 : latest.callbackCount()) ||
				current.callbackBytes() > MAX_SUFFIX || !isPhase(current.phase())) {
				break;
			}
			try {
				if (!digest(delta(directory, work), -1, MAX_DELTA).equals(current.deltaHash()) ||
					((latest == null || latest.callbackBytes() != current.callbackBytes())
						? !digest(callbacks, current.callbackBytes(), MAX_SUFFIX).equals(current.callbackHash())
						: !latest.callbackHash().equals(current.callbackHash()))) {
					break;
				}
				long earlierBytes = latest == null ? 0 : latest.callbackBytes();
				int earlierCount = latest == null ? 0 : latest.callbackCount();
				if (earlierBytes != current.callbackBytes() || earlierCount != current.callbackCount()) {
					try (var input = new BufferedInputStream(Files.newInputStream(callbacks,
						LinkOption.NOFOLLOW_LINKS))) {
						input.skipNBytes(earlierBytes);
						journal.appendPrefix(input, current.callbackBytes() - earlierBytes,
							current.callbackCount() - earlierCount);
					}
				}
			}
			catch (IOException e) {
				break;
			}
			parent = hashBytes(bytes);
			latest = current;
		}
		return latest;
	}

	private static boolean isPhase(String phase) {
		for (String possible : PHASES) {
			if (possible.equals(phase)) {
				return true;
			}
		}
		return false;
	}

	private static Path delta(Path directory, long work) {
		return directory.resolve("delta-" + work + ".bin");
	}

	private static String marker(long work) {
		return String.format(Locale.ROOT, "commit-%010d.json", work);
	}

	private static String hashBytes(byte[] bytes) {
		return HexFormat.of().formatHex(HostedQueryJournal.newDigest().digest(bytes));
	}

	private static String digest(Path file, long count, long limit) throws IOException {
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
			throw new IOException("Missing incremental checkpoint member " + file);
		}
		long size = count < 0 ? Files.size(file) : count;
		if (size > limit) {
			throw new IOException("Incremental checkpoint member exceeds its limit");
		}
		MessageDigest digest = HostedQueryJournal.newDigest();
		try (var input = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
			byte[] buffer = new byte[65536];
			while (size > 0) {
				int read = input.read(buffer, 0, (int) Math.min(size, buffer.length));
				if (read < 0) {
					throw new EOFException("Truncated incremental checkpoint member " + file);
				}
				digest.update(buffer, 0, read);
				size -= read;
			}
		}
		return HexFormat.of().formatHex(digest.digest());
	}

	private static byte[] publish(Path directory, String name, String contents) throws IOException {
		byte[] bytes = contents.getBytes(StandardCharsets.UTF_8);
		Path staged = Files.createTempFile(directory, ".hosted-", ".pending");
		try {
			Files.write(staged, bytes);
			try (var file = FileChannel.open(staged, StandardOpenOption.WRITE)) {
				file.force(true);
			}
			Files.createLink(directory.resolve(name), staged);
			forceDirectory(directory);
			return bytes;
		}
		finally {
			Files.deleteIfExists(staged);
		}
	}

	static void forceDirectory(Path directory) throws IOException {
		try (var channel = FileChannel.open(directory, StandardOpenOption.READ)) {
			channel.force(true);
		}
	}
}
