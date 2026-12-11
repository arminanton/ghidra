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
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.Test;

public class HostedQueryJournalTest {
	@Test
	public void onlyEofBetweenResponseMarkersCanSuspend() throws IOException {
		byte[] frame = { 0, 0, 1, 4 };
		assertEquals(4, DecompileProcess.readHostedFrame(new ByteArrayInputStream(frame)));
		assertEquals(-1, DecompileProcess.readHostedFrame(InputStream.nullInputStream()));
		for (int length = 1; length < frame.length; length++) {
			byte[] partial = Arrays.copyOf(frame, length);
			assertThrows(IOException.class,
				() -> DecompileProcess.readHostedFrame(new ByteArrayInputStream(partial)));
		}
		assertThrows(IOException.class,
			() -> DecompileProcess.readHostedFrame(new ByteArrayInputStream(new byte[] { 42, 0, 0, 1, 4 })));
	}


	@Test
	public void replaysFrozenCallbacksInOrderBeforeAttach() throws IOException {
		byte[] request = { 1, 2, 3, 4 };
		var journal = new HostedQueryJournal();
		var sequence = new AtomicInteger();
		HostedQueryJournal.QueryHandler handler = (query, response) -> {
			assertArrayEquals(request, query.readAllBytes());
			response.write(sequence.incrementAndGet());
		};

		var nativeResponse = new ByteArrayOutputStream();
		for (int i = 0; i < 2; ++i) {
			journal.capture(new ByteArrayInputStream(request), nativeResponse, handler);
		}
		assertArrayEquals(new byte[] { 1, 2 }, nativeResponse.toByteArray());

		var bytes = new ByteArrayOutputStream();
		journal.save(bytes);
		var restored = HostedQueryJournal.load(new ByteArrayInputStream(bytes.toByteArray()));
		assertEquals(2, restored.count());
		sequence.set(0);
		restored.replay(handler);
		assertEquals(2, sequence.get());
		assertThrows(IOException.class,
			() -> restored.replay((query, response) -> {
				query.readAllBytes();
				response.write(7);
			}));
		assertThrows(IOException.class, () -> restored.replay((query, response) -> response.write(1)));
		assertThrows(EOFException.class, () -> HostedQueryJournal.load(
			new ByteArrayInputStream(Arrays.copyOf(bytes.toByteArray(), bytes.size() - 1))));
	}
}
