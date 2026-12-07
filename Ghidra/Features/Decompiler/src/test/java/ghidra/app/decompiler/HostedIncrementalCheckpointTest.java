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

import static org.junit.Assert.*;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;

public class HostedIncrementalCheckpointTest {
	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final String BASE = "a".repeat(64);

	@Test
	public void recoverKeepsTheLastCommittedJournalPrefix() throws Exception {
		Path directory = tmp.getRoot().toPath();
		var progress = new HostedDecompilerSession.WorkerProgress(1, "suspended", "flow-instruction",
			0, 0, 0, 1, 0, 1, 0, 0, 0);
		var journal = new HostedQueryJournal();
		var calls = new AtomicInteger();
		HostedQueryJournal.QueryHandler handler = (query, answer) -> {
			assertEquals(7, query.read());
			answer.write(calls.incrementAndGet());
		};
		var response = new ByteArrayOutputStream();
		journal.capture(new ByteArrayInputStream(new byte[] { 7 }), response, handler);
		try (var recorder = new HostedIncrementalCheckpoint(directory, BASE, progress, 1,
			TaskMonitor.DUMMY)) {
			journal.capture(new ByteArrayInputStream(new byte[] { 7 }), response, handler);
			Files.writeString(directory.resolve("delta-2.bin"), "first delta");
			recorder.commit(message(2), journal);
			journal.capture(new ByteArrayInputStream(new byte[] { 7 }), response, handler);
			Files.writeString(directory.resolve("delta-3.bin"), "second delta");
			recorder.commit(message(3), journal);
			Files.writeString(directory.resolve("delta-4.bin"), "unpublished delta");
		}
		Files.write(directory.resolve("callback-suffix"), new byte[] { 1, 2, 3 },
			StandardOpenOption.APPEND);
		assertEquals(3, recover(directory, progress, handler, calls).workUnits());

		Path terminal = directory.resolve("commit-0000000003.json");
		String commit = Files.readString(terminal);
		Files.writeString(terminal, commit.replace("\"callbackCount\":2", "\"callbackCount\":3"));
		assertEquals(2, recover(directory, progress, handler, calls).workUnits());
		Files.writeString(terminal, commit);

		Files.writeString(directory.resolve("delta-3.bin"), "damaged second delta");
		assertEquals(2, recover(directory, progress, handler, calls).workUnits());
		assertThrows(IOException.class, () -> HostedIncrementalCheckpoint.recover(directory,
			"b".repeat(64), progress, new HostedQueryJournal(), TaskMonitor.DUMMY));
	}

	@Test
	public void reportsObservedExecutionBeforeAndAfterHostCommit() throws Exception {
		Path directory = tmp.getRoot().toPath();
		var base = new HostedDecompilerSession.WorkerProgress(1, "suspended", "flow-instruction",
			0, 0, 0, 128, 0, 128, 0, 0, 0);
		var journal = new HostedQueryJournal();
		var observations = new ArrayList<List<Long>>();
		var monitor = new TaskMonitorAdapter() {
			@Override
			public void setMessage(String msg) {
				try {
					var live = HostedIncrementalCheckpoint.readObservation(directory);
					long recoverable = live.recoverableThrough();
					observations.add(List.of(live.executedThrough(), recoverable,
						live.executedThrough() - recoverable));
					assertEquals("committed".equals(live.stage()),
						Files.isRegularFile(directory.resolve("commit-0000000129.json")));
					assertEquals("committed".equals(live.stage()), recoverable == 129);
				}
				catch (IOException e) {
					throw new AssertionError(e);
				}
			}
		};
		try (var recorder = new HostedIncrementalCheckpoint(directory, BASE, base, 0, monitor)) {
			byte[] nativeDelta = dataOnlyDelta(129);
			Path workerDelta = directory.resolve("delta-129.bin");
			Files.write(workerDelta, nativeDelta);
			assertEquals("flow-instruction", HostedIncrementalCheckpoint.uncommittedPhase(directory,
				BASE, 129, 128, 0, 0));
			assertNull(HostedIncrementalCheckpoint.recover(directory, BASE, base, journal,
				TaskMonitor.DUMMY));
			nativeDelta[184] ^= 1;
			Files.write(workerDelta, nativeDelta);
			assertNull(HostedIncrementalCheckpoint.uncommittedPhase(directory, BASE, 129, 128, 0, 0));
			nativeDelta[184] ^= 1;
			Files.write(workerDelta, nativeDelta);
			recorder.commit(message(129), journal);
			assertEquals(129, HostedIncrementalCheckpoint.recover(directory, BASE, base, journal,
				TaskMonitor.DUMMY).workUnits());
		}
		assertEquals(List.of(List.of(129L, 128L, 1L), List.of(129L, 129L, 0L)), observations);
	}

	private static byte[] dataOnlyDelta(int work) {
		byte[] image = new byte[216];
		var bytes = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
		bytes.put("GHDELTA1".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		bytes.put(HexFormat.of().parseHex(BASE));
		bytes.put(HexFormat.of().parseHex(BASE));
		bytes.position(80);
		bytes.put("GHWASM04".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
		bytes.putInt(152, 65536);
		bytes.putInt(168, 2);
		bytes.putInt(176, work);
		bytes.putInt(180, 1);
		var digest = HostedQueryJournal.newDigest();
		digest.update(image, 0, 184);
		bytes.position(184);
		bytes.put(digest.digest());
		return image;
	}

	private HostedIncrementalCheckpoint.Commit recover(Path directory,
			HostedDecompilerSession.WorkerProgress progress, HostedQueryJournal.QueryHandler handler,
			AtomicInteger calls) throws Exception {
		calls.set(0);
		var replayed = new HostedQueryJournal();
		replayed.capture(new ByteArrayInputStream(new byte[] { 7 }), OutputStream.nullOutputStream(),
			handler);
		var commit = HostedIncrementalCheckpoint.recover(directory, BASE, progress, replayed, TaskMonitor.DUMMY);
		calls.set(0);
		replayed.replay(handler);
		assertEquals(commit.callbackCount() + 1, replayed.count());
		return commit;
	}

	private static InputStream message(int work) throws IOException {
		var bytes = new ByteArrayOutputStream();
		try (var out = new DataOutputStream(bytes)) {
			out.writeInt(work);
			out.writeInt(0);
			out.writeInt(0);
			out.writeInt(1);
		}
		return new ByteArrayInputStream(bytes.toByteArray());
	}
}
