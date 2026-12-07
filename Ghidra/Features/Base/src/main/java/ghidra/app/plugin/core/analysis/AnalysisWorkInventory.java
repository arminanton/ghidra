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

import java.util.Locale;

import ghidra.program.model.listing.Program;

/** A timestamped inventory of what the program has discovered, in native units. */
public record AnalysisWorkInventory(long sampledAtMillis, long mappedAddresses, int functions,
		int symbols, long instructions, long definedData) {

	/** Called on the analysis thread at a safe boundary. Uses table counts, without enumerating functions. */
	public static AnalysisWorkInventory capture(Program program) {
		if (program == null || program.isClosed()) {
			return null;
		}
		var listing = program.getListing();
		return new AnalysisWorkInventory(System.currentTimeMillis(),
			program.getMemory().getNumAddresses(), program.getFunctionManager().getFunctionCount(),
			program.getSymbolTable().getNumSymbols(), listing.getNumInstructions(),
			listing.getNumDefinedData());
	}

	public String toDisplayString(String label) {
		return label + ": " + toDisplayString();
	}

	public String toDisplayString() {
		return String.format(Locale.ROOT, "%,d mapped addresses, %,d functions, %,d symbols, " +
			"%,d instructions, %,d defined data items", mappedAddresses, functions, symbols,
			instructions, definedData);
	}
}
