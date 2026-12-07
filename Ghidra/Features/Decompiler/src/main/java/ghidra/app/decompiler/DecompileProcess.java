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

import static ghidra.program.model.pcode.AttributeId.*;
import static ghidra.program.model.pcode.ElementId.*;

import java.io.*;
import java.util.List;
import java.util.concurrent.TimeUnit;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.InjectPayload;
import ghidra.program.model.lang.UnknownInstructionException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.*;
import ghidra.util.Msg;
import ghidra.util.exception.NotFoundException;
import ghidra.util.timer.GTimer;
import ghidra.util.timer.GTimerMonitor;

/**
 *
 *
 * Class for communicating with a single decompiler process.
 * The process controls decompilation for a single Program.
 * The process is initiated by the registerProgram method.
 * If the process is ready, the statusGood flag will be set
 * to true.  This flag must be checked via the isReady method
 * prior to invoking any of the public methods.  If the
 * process isn't ready, the only way to recover is by
 * reissuing the registerProgram call and making any other
 * necessary initialization calls.
 */

public class DecompileProcess {
	
	private static boolean errorDisplayed = false; // launch failure previously displayed

	//	public static DecompileProcess decompProcess = null;
	private final static byte[] command_start = { 0, 0, 1, 2 };
	private final static byte[] command_end = { 0, 0, 1, 3 };
	private final static byte[] query_response_start = { 0, 0, 1, 8 };
	private final static byte[] query_response_end = { 0, 0, 1, 9 };
	private final static byte[] string_start = { 0, 0, 1, 14 };
	private final static byte[] string_end = { 0, 0, 1, 15 };
	private final static byte[] exception_start = { 0, 0, 1, 10 };
	private final static byte[] exception_end = { 0, 0, 1, 11 };
	private final static byte[] byte_start = { 0, 0, 1, 12 };
	private final static byte[] byte_end = { 0, 0, 1, 13 };

	//private static final int MAXIMUM_RESULT_SIZE = 50 * 1024 * 1024; // maximum result size in bytes to allow from decompiler

	private Runtime runtime = Runtime.getRuntime();
	private final boolean hostedWorker;
	private final HostedQueryJournal startupJournal;
	private String[] exepath; // Path to the decompiler executable
	private Runnable timeoutRunnable;

	// Note: volatile for variables modified when we shutdown, potential from different thread
	private volatile Process nativeProcess;
	private volatile InputStream nativeIn;   // Input from decompiler
	private volatile OutputStream nativeOut; // Output to decompiler
	private volatile boolean statusGood;     // true if decompiler process is running

	private int hostedCallbackCount;
	private int archId = -1;              // architecture id for decomp process
	private DecompileCallback callback;   // Callback interface for decompiler
	private String programSource;		// String describing program for error reports
	private int maxResultSizeMBYtes = 50; // maximum result size in MBytes to allow from decompiler

	private PackedDecode paramDecoder;			// Decoder to use for queries from the decompiler
	private PatchPackedEncode resultEncoder;	// Encoder to use for query responses
	private StringIngest stringDecoder;		// Ingest of exception and status messages

	public enum DisposeState {
		NOT_DISPOSED,        // Process was/is not disposed
		DISPOSED_ON_TIMEOUT, // A timeout occurred
		DISPOSED_ON_CANCEL, // The process was cancelled
		DISPOSED_ON_STARTUP_FAILURE // The executable failed to start
	}

	private volatile DisposeState disposestate = DisposeState.NOT_DISPOSED; // How this process was (or was not) disposed

	public DecompileProcess(String path) {
		this(new String[] { path }, false, null);
	}

	DecompileProcess(List<String> command, HostedQueryJournal startupJournal) {
		this(command.toArray(String[]::new), true, startupJournal);
	}

	private DecompileProcess(String[] command, boolean hostedWorker,
			HostedQueryJournal startupJournal) {
		exepath = command;
		this.hostedWorker = hostedWorker;
		this.startupJournal = startupJournal;
//		exepath = new String[] { "/usr/bin/valgrind", "--tool=memcheck", "--leak-check=yes", "--track-origins=yes", "--error-limit=no", "--log-file=/tmp/decompvalgrindout%p.txt", path };

		timeoutRunnable = new Runnable() {
			@Override
			public void run() {
				dispose();
				disposestate = DisposeState.DISPOSED_ON_TIMEOUT;
			}
		};
		stringDecoder = new StringIngest();
	}
	
	private static synchronized boolean getAndSetErrorDisplayed() {
		boolean b = errorDisplayed;
		if (!b) {
			errorDisplayed = true;
		}
		return b;
	}

	public void dispose() {
		if (disposestate != DisposeState.NOT_DISPOSED) {
			return;
		}

		disposestate = DisposeState.DISPOSED_ON_CANCEL;
		statusGood = false;

		// Disposing sometimes hangs and we don't want to hang the swing thread.
		// A hosted worker owns a private image. Signal that child directly so a blocked
		// protocol stream cannot keep the worker running while its image is cleaned up.
		Process child = nativeProcess;
		if (hostedWorker && child != null && child.isAlive()) {
			child.toHandle().destroyForcibly();
		}
		DecompilerDisposer.dispose(child, nativeOut, nativeIn);
	}

	public DisposeState getDisposeState() {
		return disposestate;
	}

	boolean isHostedWorker() {
		return hostedWorker;
	}

	void finishHostedWorker() throws IOException {
		dispose();
		Process child = nativeProcess;
		if (child != null && child.isAlive()) {
			child.toHandle().destroyForcibly();
			try {
				if (!child.waitFor(5, TimeUnit.SECONDS)) {
					throw new IOException("Cannot reap hosted worker before removing its scratch files");
				}
			}
			catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				throw new IOException("Interrupted while reaping hosted worker", e);
			}
		}
	}

	private void setup() throws IOException {
		if (disposestate != DisposeState.NOT_DISPOSED) {
			throw new IOException("Decompiler has been disposed");
		}
		if (nativeProcess != null) {
			// Something bad happened to the process or the interface
			// and now we try to restart
			nativeProcess.destroy(); // Make sure previous bad process is killed           			
			nativeProcess = null;
		}
		if (exepath == null || exepath.length == 0 || exepath[0] == null) {
			throw new IOException("Could not find decompiler executable");
		}
		IOException exc = null;
		statusGood = false;
		
		try {
			if (hostedWorker) {
				var builder = new ProcessBuilder(exepath).redirectError(ProcessBuilder.Redirect.INHERIT);
				builder.environment().clear();
				builder.environment().put("LC_ALL", "C");
				builder.environment().put("TZ", "UTC");
				nativeProcess = builder.start();
			}
			else {
				nativeProcess = runtime.exec(exepath);
				// Give the standard native engine time to report startup errors.
				try {
					nativeProcess.waitFor(200, TimeUnit.MILLISECONDS);
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}

			nativeIn = nativeProcess.getInputStream();
			nativeOut = nativeProcess.getOutputStream();
			
			if (hostedWorker && disposestate != DisposeState.NOT_DISPOSED) {
				throw new IOException("Hosted worker was cancelled during startup");
			}
			// A resumed worker can finish before the host starts reading its result.
			statusGood = hostedWorker || nativeProcess.isAlive();
			if (!statusGood) {
				if (!getAndSetErrorDisplayed()) {
					String err = new String(nativeProcess.getErrorStream().readAllBytes());
					String errorDetail = "Decompiler executable may not be compatible with your system and may need to be rebuilt.\n" +
							"(see GettingStarted.md, 'Building Native Components').\n\n" +
							err;		
					Msg.showError(this, null, "Failed to launch Decompiler process", errorDetail);
				}
			}
		}
		catch (IOException e) {
			exc = e; // permission error, etc.
		}
		finally {
			if (!statusGood) {
				disposestate = DisposeState.DISPOSED_ON_STARTUP_FAILURE;
				if (nativeProcess != null) {
					nativeProcess.destroy();          			
					nativeProcess = null;
				}
				if (exc == null) {
					exc = new IOException("Decompiler process failed to launch (see log for details)");
				}
				throw exc;
			}
		}
	}

	private int readToBurst() throws IOException {
		return readToBurst(nativeIn);
	}

	private int readToBurst(InputStream input) throws IOException {
		if (input == null) {
			// we've been disposed!
			// (not sure if throwing an exception the best)
			throw new IOException("Decompiler disposed!");
		}

		int cur;
		for (;;) {
			do {
				cur = input.read();
			}
			while (cur > 0);
			if (cur == -1) {
				break;
			}
			do {
				cur = input.read();
			}
			while (cur == 0);
			if (cur == 1) {
				cur = input.read();
				if (cur == -1) {
					break;
				}
				return cur;
			}
			if (cur == -1) {
				break;
			}
		}
		throw new IOException("Decompiler process died");
	}

	private void readToResponse() throws IOException, DecompileException {
		nativeOut.flush(); // Make sure decompiler has access to all the info it has been sent
		int type;
		do {
			type = readToBurst();
		}
		while ((type & 1) == 1);
		if (type == 10) {
			generateException();
		}
		if (type == 6) {
			return;
		}
		throw new IOException("Ghidra/decompiler alignment error");
	}

	private int readToBuffer(ByteIngest buf) throws IOException {
		return readToBuffer(buf, nativeIn);
	}

	private int readToBuffer(ByteIngest buf, InputStream input) throws IOException {
		int cur;
		for (;;) {
			buf.ingestStreamToNextTerminator(input);
			do {
				cur = input.read();
			}
			while (cur == 0);
			if (cur == 1) {
				cur = input.read();
				if (cur > 0) {
					return cur;
				}
			}
			if (cur == -1) {
				break;
			}
		}
		throw new IOException("Decompiler process died");
	}

	private void readQueryParam(ByteIngest ingester) throws IOException {
		readQueryParam(ingester, nativeIn);
	}

	private void readQueryParam(ByteIngest ingester, InputStream input) throws IOException {
		int type = readToBurst(input);
		if (type != 14) {
			throw new IOException("GHIDRA/decompiler alignment error");
		}
		ingester.open(1 << 16, programSource);
		type = readToBuffer(ingester, input);
		if (type != 15) {
			throw new IOException("GHIDRA/decompiler alignment error");
		}
		ingester.endIngest();
	}

	private void writeString(String msg) throws IOException {
		writeString(nativeOut, msg);
	}

	private void writeString(CachedEncoder byteResult) throws IOException {
		writeString(nativeOut, byteResult);
	}

	private static void writeString(OutputStream output, String msg) throws IOException {
		if (output != null) {
			output.write(string_start);
			output.write(msg.getBytes());
			output.write(string_end);
		}
	}

	private static void writeString(OutputStream output, CachedEncoder byteResult)
			throws IOException {
		if (output != null) {
			output.write(string_start);
			byteResult.writeTo(output);
			output.write(string_end);
		}
	}

	private void generateException() throws IOException, DecompileException {
		readQueryParam(stringDecoder);
		String type = stringDecoder.toString();
		readQueryParam(stringDecoder);
		String message = stringDecoder.toString();
		readToBurst(); // Read exception terminator
		if (type.equals("alignment")) {
			throw new IOException("Alignment error: " + message);
		}
		throw new DecompileException(type, message);
	}

	private void generateWarning() throws IOException {
		stringDecoder.open(1 << 16, programSource);
		int type = readToBuffer(stringDecoder);
		if (type != 19) {
			throw new IOException("GHIDRA/decompiler alignment error");
		}
		stringDecoder.endIngest();
		Msg.warn(this, stringDecoder.toString());
		stringDecoder.clear();
	}

	private void processQuery(InputStream input, OutputStream output, boolean exact)
			throws IOException {
		readQueryParam(paramDecoder, input);
		try {
			int commandId = paramDecoder.openElement();
			switch (commandId) {
				case COMMAND_ISNAMEUSED:
					isNameUsed(output);
					break;
				case COMMAND_GETBYTES:
					getBytes(output);
					break;
				case COMMAND_GETCOMMENTS:
					getComments(output);
					break;
				case COMMAND_GETCALLFIXUP:
					getPcodeInject(output, InjectPayload.CALLFIXUP_TYPE);
					break;
				case COMMAND_GETCALLOTHERFIXUP:
					getPcodeInject(output, InjectPayload.CALLOTHERFIXUP_TYPE);
					break;
				case COMMAND_GETCALLMECH:
					getPcodeInject(output, InjectPayload.CALLMECHANISM_TYPE);
					break;
				case COMMAND_GETPCODEEXECUTABLE:
					getPcodeInject(output, InjectPayload.EXECUTABLEPCODE_TYPE);
					break;
				case COMMAND_GETCPOOLREF:
					getCPoolRef(output);
					break;
				case COMMAND_GETEXTERNALREF:
					getExternalRef(output);
					break;
				case COMMAND_GETMAPPEDSYMBOLS:
					getMappedSymbols(output);
					break;
				case COMMAND_GETNAMESPACEPATH:
					getNamespacePath(output);
					break;
				case COMMAND_GETPCODE:
					getPcode(output);
					break;
				case COMMAND_GETREGISTER:
					getRegister(output);
					break;
				case COMMAND_GETREGISTERNAME:
					getRegisterName(output);
					break;
				case COMMAND_GETSTRINGDATA:
					getStringData(output);
					break;
				case COMMAND_GETCODELABEL:
					getCodeLabel(output);
					break;
				case COMMAND_GETDATATYPE:
					getDataType(output);
					break;
				case COMMAND_GETTRACKEDREGISTERS:
					getTrackedRegisters(output);
					break;
				case COMMAND_GETUSEROPNAME:
					getUserOpName(output);
					break;
				default:
					throw new Exception("Unsupported decompiler query");
			}
		}
		catch (Exception e) {
			// Return the callback error to the native decompiler.
			output.write(exception_start);
			String extype = e.getClass().getName();
			String msg = e.getMessage();
			if (msg == null) {
				msg = "";
			}
			writeString(output, extype);
			writeString(output, msg);
			output.write(exception_end);

			if (disposestate == DisposeState.NOT_DISPOSED) {
				Msg.error(this, "Unexpected Exception: " + e.getMessage(), e);
			}
		}
		output.flush();
		int terminator = readToBurst(input);
		if (exact && terminator != 5) {
			throw new IOException("Ghidra/decompiler query terminator alignment error");
		}
	}

	private void processHostedQuery(InputStream input, OutputStream output) throws IOException {
		processQuery(input, output, true);
	}

	private void readResponse(ByteIngest mainResponse) throws IOException, DecompileException {
		mainResponse.clear();
		readToResponse();
		readResponseFrames(mainResponse, startupJournal, false, null);
	}

	// At a hosted boundary the response header has already arrived. EOF is a checkpoint
	// candidate only between complete query exchanges and before result framing starts.
	private boolean readResponseFrames(ByteIngest mainResponse, HostedQueryJournal journal, boolean hosted, HostedIncrementalCheckpoint recorder)
			throws IOException, DecompileException {
		int type = hosted ? readHostedFrame() : readToBurst();
		boolean resultStarted = false;
		boolean messageStarted = false;
		ByteIngest currentResponse = null;

		while (type != 7) {
			switch (type) {
				case -1:
					if (hosted && !resultStarted && !messageStarted) {
						return false;
					}
					throw new EOFException("Hosted worker stopped during final response");
				case 4:
					if (journal == null) {
						processQuery(nativeIn, nativeOut, hosted);
					}
					else {
						journal.capture(nativeIn, nativeOut, this::processHostedQuery);
					}
					if (hosted) {
						hostedCallbackCount++;
					}
					break;
				case 6:
					throw new IOException("GHIDRA/decompiler out of alignment");
				case 10:
					generateException();
					break;
				case 14:			// Start of the main decompiler output
					if (hosted && (resultStarted || messageStarted)) {
						throw new IOException("Hosted worker returned an out-of-order result frame");
					}
					resultStarted = true;
					if (currentResponse != null) {
						throw new IOException("Nested decompiler output");
					}
					// Allocate storage buffer for the result, which is generally not tiny. So we
					// start with any initial allocation of 1024 bytes, also give an absolute upper bound
					// determined by maxResultSizeMBYtes
					currentResponse = mainResponse;
					currentResponse.open(maxResultSizeMBYtes << 20, programSource);
					break;
				case 15:			// This is the end of the main decompiler output
					if (currentResponse == null || (hosted && currentResponse != mainResponse)) {
						throw new IOException("Mismatched string header");
					}
					currentResponse.endIngest();
					currentResponse = null;		// Reset current buffer as a native message may follow
					break;
				case 16:			// Beginning of any error message from the decompiler
					if (hosted && (messageStarted || currentResponse != null)) {
						throw new IOException("Hosted worker returned an out-of-order message frame");
					}
					messageStarted = true;
					if (currentResponse != null) {	// If error message comes before end of main response
						currentResponse.clear();	// Don't try to parse main response
					}
					currentResponse = stringDecoder;
					currentResponse.open(1 << 20, programSource);
					break;
				case 17:			// End of the error message from the decompiler
					if (currentResponse == null || (hosted && currentResponse != stringDecoder)) {
						throw new IOException("Mismatched message header");
					}
					currentResponse.endIngest();
					callback.setErrorMessage(currentResponse.toString());
					currentResponse = null;
					break;
				case 20:
					if (!hosted || recorder == null || resultStarted || messageStarted ||
						currentResponse != null) {
						throw new IOException("Unexpected incremental decompiler checkpoint frame");
					}
					recorder.commit(nativeIn, journal);
					nativeOut.write('A');
					nativeOut.flush();
					break;
				case 18:			// Beginning of informational message
					generateWarning();
					break;
				default:
					throw new IOException("GHIDRA/decompiler alignment error");

			}
			if (currentResponse == null) {
				type = hosted ? readHostedFrame() : readToBurst();
			}
			else {
				type = readToBuffer(currentResponse);
			}
		}
		if (hosted && currentResponse != null) {
			throw new IOException("Hosted worker returned an incomplete response frame");
		}
		return true;
	}

	private int readHostedFrame() throws IOException {
		return readHostedFrame(nativeIn);
	}

	static int readHostedFrame(InputStream stream) throws IOException {
		int first = stream.read();
		if (first == -1) {
			return -1;
		}
		if (first != 0 || stream.read() != 0 || stream.read() != 1) {
			throw new IOException("Invalid hosted worker response frame");
		}
		int type = stream.read();
		if (type <= 0) {
			throw new EOFException("Incomplete hosted worker response marker");
		}
		return type;
	}

	/**
	 * Continue the hosted command without repeating its registration or decompile request.
	 * First replay previous wire queries against the immutable program to rebuild the
	 * host callback's transient state before the backend can ask a new question.
	 */
	synchronized boolean hostedDecompile(DecompileCallback target,
			DecompInterface.EncodeDecodeSet encodeSet, int timeoutSecs,
			HostedQueryJournal journal, boolean resume, boolean allowSuspend, boolean captureJournal,
			HostedIncrementalCheckpoint recorder)
			throws IOException, DecompileException {
		if (!hostedWorker || (resume ? nativeProcess != null : !statusGood)) {
			throw new IOException("Invalid hosted worker state");
		}
		callback = target;
		paramDecoder = encodeSet.callbackQuery;
		resultEncoder = encodeSet.callbackResponse;
		encodeSet.mainResponse.clear();
		hostedCallbackCount = 0;
		if (resume) {
			replayHostedQueries(journal);
			setup();
			archId = 0; // The session owns a single registration in a fresh worker.
		}
		else if (archId != 0) {
			throw new IOException("Hosted worker returned an unexpected registration ID");
		}
		GTimerMonitor timer = GTimer.scheduleRunnable(getTimeoutMs(timeoutSecs), timeoutRunnable);
		try {
			if (!resume) {
				write(command_start);
				writeString("decompileAt");
				writeString(Integer.toString(archId));
				writeString(encodeSet.mainQuery);
				write(command_end);
				nativeOut.flush();
				if (readHostedFrame() != 6) {
					throw new IOException("Hosted worker did not open the decompile response");
				}
			}
			if (readResponseFrames(encodeSet.mainResponse, captureJournal ? journal : null, true, recorder)) {
				String message = target.getErrorMessage();
				if (deregisterProgram() != 1 || !nativeProcess.waitFor(5, TimeUnit.SECONDS) ||
					nativeProcess.exitValue() != 0) {
					throw new IOException("Hosted worker did not finish cleanly");
				}
				target.setErrorMessage(message);
				return false;
			}
			if (allowSuspend && !timer.didRun() && disposestate == DisposeState.NOT_DISPOSED &&
				nativeProcess.waitFor(5, TimeUnit.SECONDS) && nativeProcess.exitValue() == 75) {
				return true;
			}
			throw new EOFException("Hosted worker exited without a complete decompile response");
		}
		catch (IOException | DecompileException e) {
			if (timer.didRun()) {
				var timeout = new java.net.SocketTimeoutException("Hosted decompilation timed out");
				timeout.initCause(e);
				throw timeout;
			}
			throw e;
		}
		catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IOException("Interrupted while waiting for hosted worker", e);
		}
		finally {
			timer.cancel();
		}
	}

	int hostedCallbackCount() {
		return hostedCallbackCount;
	}

	private void replayHostedQueries(HostedQueryJournal journal) throws IOException {
		journal.replay((query, response) -> {
			if (disposestate != DisposeState.NOT_DISPOSED) {
				throw new InterruptedIOException("Hosted callback reconstruction was interrupted");
			}
			processHostedQuery(query, response);
		});
	}

	void replayHostedFunction(DecompileCallback target, DecompInterface.EncodeDecodeSet encoding,
			HostedQueryJournal expected) throws IOException {
		callback = target;
		paramDecoder = encoding.callbackQuery;
		resultEncoder = encoding.callbackResponse;
		replayHostedQueries(expected);
	}

	void replayHostedStartup(DecompileCallback target, Program program, HostedQueryJournal expected)
			throws IOException {
		prepareCallbacks(target, program);
		replayHostedQueries(expected);
	}

	private void prepareCallbacks(DecompileCallback target, Program program) {
		callback = target;
		programSource = program.getName();
		paramDecoder = new PackedDecode(program.getAddressFactory());
		resultEncoder = new PatchPackedEncode();
	}

	// Calls to the decompiler

	/**
	 * Initialize decompiler for a particular platform
	 * @param cback = callback object for decompiler
	 * @param pspecxml = string containing .pspec xml
	 * @param cspecxml = string containing .cspec xml
	 * @param tspecxml = XML string containing translator spec
	 * @param coretypesxml = XML description of core data-types
	 * @param program is the program being registered
	 * @throws IOException for problems with the pipe to the decompiler process
	 * @throws DecompileException for problems executing the command
	 */
	public synchronized void registerProgram(DecompileCallback cback, String pspecxml,
			String cspecxml, String tspecxml, String coretypesxml, Program program)
			throws IOException, DecompileException {
		prepareCallbacks(cback, program);

		StringIngest response = new StringIngest();	// Don't use stringDecoder

		setup();
		try {
			write(command_start);
			writeString("registerProgram");
			writeString(pspecxml);
			writeString(cspecxml);
			writeString(tspecxml);
			writeString(coretypesxml);
			write(command_end);
			readResponse(response);
		}
		catch (IOException e) {
			statusGood = false;
			throw e;
		}
		archId = Integer.parseInt(response.toString());
	}

	/**
	 * Free decompiler resources
	 * @return 1 if a program was actively deregistered, 0 otherwise
	 * @throws IOException for problems with the pipe to the decompiler
	 * @throws DecompileException for problems executing the command
	 */
	public synchronized int deregisterProgram() throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException("deregisterProgram called on bad process");
		}
		// Once a program is deregistered, the process is never
		// used again
		statusGood = false;
		write(command_start);
		writeString("deregisterProgram");
		writeString(Integer.toString(archId));
		write(command_end);
		paramDecoder = null;		// Don't expect callback queries
		resultEncoder = null;
		StringIngest response = new StringIngest();		// Don't use stringResponse
		readResponse(response);
		int res = Integer.parseInt(response.toString());
		callback = null;
		programSource = null;
		paramDecoder = null;
		resultEncoder = null;
		return res;
	}

	/**
	 * Send a single command to the decompiler with no parameters and return response
	 * @param command is the name of the command to execute
	 * @param response the response accumulator
	 * @throws IOException for any problems with the pipe to the decompiler process
	 * @throws DecompileException for any problems executing the command
	 */
	public synchronized void sendCommand(String command, ByteIngest response)
			throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException(command + " called on bad process");
		}
		paramDecoder = null;	// Don't expect callback queries
		resultEncoder = null;
		try {
			write(command_start);
			writeString(command);
			writeString(Integer.toString(archId));
			write(command_end);
			readResponse(response);
		}
		catch (IOException e) {
			statusGood = false;
			throw e;
		}
	}

	public synchronized boolean isReady() {
		return statusGood;
	}

	/**
	 * Execute a command with a timeout.  Parameters are in the encodingSet.mainQuery.
	 * The response gets written to encodingSet.mainResponse.  
	 * @param command the decompiler should execute
	 * @param timeoutSecs the number of seconds to run before timing out
	 * @param encodeSet contains encoded parameters and the response container
	 * @throws IOException for any problems with the pipe to the decompiler process
	 * @throws DecompileException for any problems while executing the command
	 */
	public synchronized void sendCommandTimeout(String command, int timeoutSecs,
			DecompInterface.EncodeDecodeSet encodeSet) throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException(command + " called on bad process");
		}

		paramDecoder = encodeSet.callbackQuery;
		resultEncoder = encodeSet.callbackResponse;
		int validatedTimeoutMs = getTimeoutMs(timeoutSecs);
		GTimerMonitor timerMonitor = GTimer.scheduleRunnable(validatedTimeoutMs, timeoutRunnable);

		try {
			write(command_start);
			writeString(command);
			writeString(Integer.toString(archId));
			writeString(encodeSet.mainQuery);
			write(command_end);
			readResponse(encodeSet.mainResponse);
		}
		catch (IOException e) {
			statusGood = false;
			if (timerMonitor.didRun()) {
				// Timeout occurred
				throw new DecompileException("process", "timeout");
			}
			throw e;
		}
		finally {
			timerMonitor.cancel();
		}
	}

	private int getTimeoutMs(int timeoutSecs) {
		if (timeoutSecs == 0) {
			return -1;
		}
		return timeoutSecs * 1000;
	}

	/**
	 * Send a command with 2 parameters to the decompiler and read the result
	 * @param command string to send
	 * @param param1  is the first parameter string
	 * @param param2  is the second parameter string
	 * @param response the response accumulator
	 * @throws IOException for any problems with the pipe to the decompiler process
	 * @throws DecompileException for problems executing the command
	 */
	public synchronized void sendCommand2Params(String command, String param1, String param2,
			ByteIngest response) throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException(command + " called on bad process");
		}
		paramDecoder = null;	// Don't expect callback queries
		resultEncoder = null;
		try {
			write(command_start);
			writeString(command);
			writeString(Integer.toString(archId));
			writeString(param1);
			writeString(param2);
			write(command_end);
			readResponse(response);
		}
		catch (IOException e) {
			statusGood = false;
			throw e;
		}
	}

	/**
	 * Set an upper limit on the amount of data that can be sent back by the decompiler in response
	 * to a single command.
	 * @param maxResultSizeMBytes is the maximum size in megabytes
	 */
	public void setMaxResultSize(int maxResultSizeMBytes) {
		this.maxResultSizeMBYtes = maxResultSizeMBytes;
	}

	/**
	 * Send a command to the decompiler with one parameter and return the result
	 * @param command is the command string
	 * @param param1 is the encoded parameter
	 * @param response is the result accumulator
	 * @throws IOException for problems with the pipe to the decompiler process
	 * @throws DecompileException for problems executing the command
	 */
	public synchronized void sendCommand1Param(String command, CachedEncoder param1,
			ByteIngest response) throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException(command + " called on bad process");
		}
		paramDecoder = null;	// Don't expect callback queries
		resultEncoder = null;
		try {
			write(command_start);
			writeString(command);
			writeString(Integer.toString(archId));
			writeString(param1);
			write(command_end);
			readResponse(response);
		}
		catch (IOException e) {
			statusGood = false;
			throw e;
		}
	}

	/**
	 * Send a command to the decompiler with one parameter and return the result
	 * @param command is the command string
	 * @param param1 is the parameter encoded as a string
	 * @param response is the result accumulator
	 * @throws IOException for problems with the pipe to the decompiler process
	 * @throws DecompileException for problems executing the command
	 */
	public synchronized void sendCommand1Param(String command, String param1, ByteIngest response)
			throws IOException, DecompileException {
		if (!statusGood) {
			throw new IOException(command + " called on bad process");
		}
		paramDecoder = null;	// Don't expect callback queries
		resultEncoder = null;
		try {
			write(command_start);
			writeString(command);
			writeString(Integer.toString(archId));
			writeString(param1);
			write(command_end);
			readResponse(response);
		}
		catch (IOException e) {
			statusGood = false;
			throw e;
		}
	}

	// Calls from the decompiler

	private void getRegister(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		String name = paramDecoder.readString(ATTRIB_NAME);
		callback.getRegister(name, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getRegisterName(OutputStream output) throws IOException, DecoderException {
		int el = paramDecoder.openElement(ELEM_ADDR);
		Address addr = AddressXML.decodeFromAttributes(paramDecoder);
		int size = (int) paramDecoder.readSignedInteger(ATTRIB_SIZE);
		paramDecoder.closeElement(el);

		String res = callback.getRegisterName(addr, size);
		output.write(query_response_start);
		writeString(output, res);
		output.write(query_response_end);
	}

	private void getTrackedRegisters(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		Address addr = AddressXML.decode(paramDecoder);
		callback.getTrackedRegisters(addr, resultEncoder);
		output.write(query_response_start);
		writeString(output, resultEncoder);
		output.write(query_response_end);
	}

	private void getUserOpName(OutputStream output) throws IOException, DecoderException {
		int index = (int) paramDecoder.readSignedInteger(ATTRIB_INDEX);
		String res = callback.getUserOpName(index);
		if (res == null) {
			res = "";
		}
		output.write(query_response_start);
		writeString(output, res);
		output.write(query_response_end);
	}

	private void getPcode(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		Address addr = AddressXML.decode(paramDecoder);
		callback.getPcode(addr, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getPcodeInject(OutputStream output, int type) throws IOException, DecoderException,
			UnknownInstructionException, MemoryAccessException, NotFoundException {
		resultEncoder.clear();
		String name = paramDecoder.readString(ATTRIB_NAME);
		callback.getPcodeInject(name, paramDecoder, type, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getCPoolRef(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		int size = (int) paramDecoder.readSignedInteger(ATTRIB_SIZE);
		long refs[] = new long[size];
		for (int i = 0; i < size; ++i) {
			int el = paramDecoder.openElement(ELEM_VALUE);
			refs[i] = paramDecoder.readUnsignedInteger(ATTRIB_CONTENT);
			paramDecoder.closeElement(el);
		}
		callback.getCPoolRef(refs, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getMappedSymbols(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		Address addr = AddressXML.decode(paramDecoder);
		callback.getMappedSymbols(addr, resultEncoder);

		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getNamespacePath(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		long id = paramDecoder.readUnsignedInteger(ATTRIB_ID);
		callback.getNamespacePath(id, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void isNameUsed(OutputStream output) throws IOException, DecoderException {
		String name = paramDecoder.readString(ATTRIB_NAME);
		long startId = paramDecoder.readUnsignedInteger(ATTRIB_FIRST);
		long stopId = paramDecoder.readUnsignedInteger(ATTRIB_LAST);
		boolean res = callback.isNameUsed(name, startId, stopId);
		output.write(query_response_start);
		output.write(string_start);
		output.write(res ? 't' : 'f');
		output.write(string_end);
		output.write(query_response_end);
	}

	private void getExternalRef(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		Address addr = AddressXML.decode(paramDecoder);
		callback.getExternalRef(addr, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getCodeLabel(OutputStream output) throws IOException, DecoderException {
		Address addr = AddressXML.decode(paramDecoder);
		String res = callback.getCodeLabel(addr);
		if (res == null) {
			res = "";
		}
		output.write(query_response_start);
		writeString(output, res);
		output.write(query_response_end);
	}

	private void getComments(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		int types = (int) paramDecoder.readUnsignedInteger(ATTRIB_TYPE);
		Address addr = AddressXML.decode(paramDecoder);

		callback.getComments(addr, types, resultEncoder);
		output.write(query_response_start);
		writeString(output, resultEncoder);
		output.write(query_response_end);
	}

	private void getDataType(OutputStream output) throws IOException, DecoderException {
		resultEncoder.clear();
		String name = paramDecoder.readString(ATTRIB_NAME);
		long id = paramDecoder.readSignedInteger(ATTRIB_ID);
		callback.getDataType(name, id, resultEncoder);
		output.write(query_response_start);
		if (!resultEncoder.isEmpty()) {
			writeString(output, resultEncoder);
		}
		output.write(query_response_end);
	}

	private void getBytes(OutputStream output) throws IOException, DecoderException {
		int el = paramDecoder.openElement(ELEM_ADDR);
		Address addr = AddressXML.decodeFromAttributes(paramDecoder);
		int size = (int) paramDecoder.readSignedInteger(ATTRIB_SIZE);
		paramDecoder.closeElement(el);
		byte[] res = callback.getBytes(addr, size);
		output.write(query_response_start);
		if ((res != null) && (res.length > 0)) {
			output.write(byte_start);
			byte[] dblres = new byte[res.length * 2];
			for (int i = 0; i < res.length; i++) {
				dblres[i * 2] = (byte) (((res[i] >> 4) & 0xf) + 65);
				dblres[i * 2 + 1] = (byte) ((res[i] & 0xf) + 65);
			}
			output.write(dblres);
			output.write(byte_end);
		}
		output.write(query_response_end);
	}

	private void getStringData(OutputStream output) throws IOException, DecoderException {
		int maxChars = (int) paramDecoder.readSignedInteger(ATTRIB_MAXSIZE);
		String dtName = paramDecoder.readString(ATTRIB_TYPE);
		long dtId = paramDecoder.readUnsignedInteger(ATTRIB_ID);
		Address addr = AddressXML.decode(paramDecoder);
		DecompileCallback.StringData stringData =
			callback.getStringData(addr, maxChars, dtName, dtId);
		output.write(query_response_start);
		if (stringData != null) {
			byte[] res = stringData.byteData;
			int sz = res.length + 1;		// We add a null terminator character
			int sz1 = (sz & 0x3f) + 0x20;
			sz >>>= 6;
			int sz2 = (sz & 0x3f) + 0x20;
			output.write(byte_start);
			output.write(sz1);
			output.write(sz2);
			output.write(stringData.isTruncated ? 1 : 0);
			byte[] dblres = new byte[res.length * 2 + 2];
			for (int i = 0; i < res.length; i++) {
				dblres[i * 2] = (byte) (((res[i] >> 4) & 0xf) + 65);
				dblres[i * 2 + 1] = (byte) ((res[i] & 0xf) + 65);
			}
			dblres[res.length * 2] = 65;		// Adding null terminator
			dblres[res.length * 2 + 1] = 65;
			output.write(dblres);
			output.write(byte_end);
		}
		output.write(query_response_end);
	}

	private void write(byte[] bytes) throws IOException {
		if (nativeOut == null) {
			return;
		}

		nativeOut.write(bytes);
	}

}
