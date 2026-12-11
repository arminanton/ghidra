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
import java.security.*;
import java.util.*;

/** State needed to reconstruct the Java side of an interrupted native command. */
final class HostedQueryJournal {
	private static final String FORMAT = "Ghidra hosted callback journal 1";
	private static final int MAX_QUERY = 1024 * 1024;
	private static final int MAX_BYTES = 64 * 1024 * 1024;
	private static final int MAX_EXCHANGES = 250_000;
	private static final int DIGEST_BYTES = 32;
	private final List<Exchange> exchanges = new ArrayList<>();
	private int size;

	record Exchange(byte[] query, byte[] digest) {}

	interface QueryHandler {
		void process(InputStream query, OutputStream response) throws IOException;
	}

	void capture(InputStream input, OutputStream output, QueryHandler handler) throws IOException {
		var query = new ByteArrayOutputStream();
		var recording = new FilterInputStream(input) {
			@Override
			public int read() throws IOException {
				int value = in.read();
				if (value >= 0) {
					checkBudget(query.size() + 1);
					query.write(value);
				}
				return value;
			}

			@Override
			public int read(byte[] bytes, int off, int len) throws IOException {
				int n = in.read(bytes, off, len);
				if (n > 0) {
					checkBudget(query.size() + n);
					query.write(bytes, off, n);
				}
				return n;
			}
		};
		var response = new DigestOutputStream(output, HostedQueryJournal.newDigest());
		handler.process(recording, response);
		exchanges.add(new Exchange(query.toByteArray(), response.getMessageDigest().digest()));
		size += query.size();
	}

	static MessageDigest newDigest() {
		try {
			return MessageDigest.getInstance("SHA-256");
		}
		catch (NoSuchAlgorithmException e) {
			throw new AssertionError(e);
		}
	}

	int count() {
		return exchanges.size();
	}

	void replay(QueryHandler handler) throws IOException {
		for (int i = 0; i < exchanges.size(); ++i) {
			var exchange = exchanges.get(i);
			var input = new ByteArrayInputStream(exchange.query());
			var response =
				new DigestOutputStream(OutputStream.nullOutputStream(), HostedQueryJournal.newDigest());
			handler.process(input, response);
			if (!MessageDigest.isEqual(exchange.digest(), response.getMessageDigest().digest()) ||
				input.available() != 0) {
				throw new IOException("Frozen host callback " + (i + 1) +
					" does not match the original exchange");
			}
		}
	}

	private void checkBudget(int bytes) throws IOException {
		if (bytes <= 0 || bytes > MAX_QUERY || size > MAX_BYTES - bytes ||
			exchanges.size() >= MAX_EXCHANGES) {
			throw new IOException("Hosted callback journal exceeds its recording limits");
		}
	}

	/** Persist only the callback records first seen after the compact base. */
	void appendRecords(OutputStream output, int first) throws IOException {
		var data = new DataOutputStream(output);
		for (int i = first; i < exchanges.size(); ++i) {
			writeExchange(data, exchanges.get(i));
		}
		data.flush();
	}

	void appendPrefix(InputStream input, long bytes, int count) throws IOException {
		if (bytes < 0 || bytes > MAX_BYTES + (long) MAX_EXCHANGES * (4 + DIGEST_BYTES) ||
			count < 0 || count > MAX_EXCHANGES - exchanges.size()) {
			throw new IOException("Invalid hosted callback suffix bounds");
		}
		var data = new DataInputStream(input);
		var loaded = new ArrayList<Exchange>();
		int addedSize = 0;
		for (int i = 0; i < count; ++i) {
			if (bytes < 4 + DIGEST_BYTES) {
				throw new EOFException("Truncated hosted callback suffix");
			}
			int length = data.readInt();
			if (length <= 0 || length > MAX_QUERY || length > MAX_BYTES - size - addedSize) {
				throw new IOException("Hosted callback suffix exceeds its recording limits");
			}
			bytes -= 4L + length + DIGEST_BYTES;
			if (bytes < 0) {
				throw new EOFException("Truncated hosted callback suffix record");
			}
			byte[] query = data.readNBytes(length);
			byte[] digest = data.readNBytes(DIGEST_BYTES);
			if (query.length != length || digest.length != DIGEST_BYTES) {
				throw new EOFException("Truncated hosted callback suffix record");
			}
			loaded.add(new Exchange(query, digest));
			addedSize += length;
		}
		if (bytes != 0) {
			throw new IOException("Hosted callback suffix length and record count disagree");
		}
		exchanges.addAll(loaded);
		size += addedSize;
	}

	private static void writeExchange(DataOutputStream data, Exchange exchange) throws IOException {
		data.writeInt(exchange.query().length);
		data.write(exchange.query());
		data.write(exchange.digest());
	}

	void save(OutputStream output) throws IOException {
		var data = new DataOutputStream(output);
		data.writeUTF(FORMAT);
		data.writeInt(exchanges.size());
		for (var exchange : exchanges) {
			writeExchange(data, exchange);
		}
		data.flush();
	}

	String sha256() throws IOException {
		var digest = HostedQueryJournal.newDigest();
		save(new DigestOutputStream(OutputStream.nullOutputStream(), digest));
		return HexFormat.of().formatHex(digest.digest());
	}

	static HostedQueryJournal load(InputStream input) throws IOException {
		var data = new DataInputStream(input);
		if (!FORMAT.equals(data.readUTF())) {
			throw new IOException("Invalid hosted callback journal format");
		}
		int count = data.readInt();
		if (count < 0 || count > MAX_EXCHANGES) {
			throw new IOException("Invalid hosted callback count");
		}
		var journal = new HostedQueryJournal();
		for (int i = 0; i < count; ++i) {
			int bytes = data.readInt();
			journal.checkBudget(bytes);
			byte[] query = data.readNBytes(bytes);
			byte[] digest = data.readNBytes(DIGEST_BYTES);
			if (query.length != bytes || digest.length != DIGEST_BYTES) {
				throw new EOFException("Truncated hosted callback exchange");
			}
			journal.exchanges.add(new Exchange(query, digest));
			journal.size += bytes;
		}
		if (data.read() != -1) {
			throw new IOException("Unexpected data after hosted callback journal");
		}
		return journal;
	}
}
