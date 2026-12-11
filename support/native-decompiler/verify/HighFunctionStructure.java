// Write the decoded native result in a stable, diffable order.
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.*;

final class HighFunctionStructure {
	static void write(DecompileResults result, Path destination) throws IOException {
		HighFunction high = result.getHighFunction();
		if (high == null) {
			throw new IOException("Native result has no decoded HighFunction");
		}
		var blocks = new ArrayList<Map<String, Object>>();
		int operations = 0;
		Set<PcodeOp> included = Collections.newSetFromMap(new IdentityHashMap<>());
		var ordered = high.getBasicBlocks().stream().filter(Objects::nonNull)
				.sorted(Comparator.comparingInt(PcodeBlock::getIndex)).toList();
		for (PcodeBlockBasic block : ordered) {
			var outgoing = new ArrayList<List<Integer>>();
			for (int i = 0; i < block.getOutSize(); ++i) {
				outgoing.add(List.of(block.getOut(i).getIndex(), block.getOutRevIndex(i)));
			}
			var incoming = new ArrayList<List<Integer>>();
			for (int i = 0; i < block.getInSize(); ++i) {
				incoming.add(List.of(block.getIn(i).getIndex(), block.getInRevIndex(i)));
			}
			var ops = new ArrayList<Map<String, Object>>();
			for (Iterator<PcodeOp> iterator = block.getIterator(); iterator.hasNext();) {
				PcodeOp op = iterator.next();
				included.add(op);
				ops.add(operation(op));
			}
			var row = new LinkedHashMap<String, Object>();
			row.put("index", block.getIndex());
			row.put("start", address(block.getStart()));
			row.put("stop", address(block.getStop()));
			row.put("out", outgoing);
			row.put("in", incoming);
			row.put("operations", ops);
			blocks.add(row);
			operations += ops.size();
		}
		if (blocks.isEmpty() || operations == 0) {
			throw new IOException("No decoded CFG or P-code operations");
		}

		var gson = new GsonBuilder().serializeNulls().setPrettyPrinting().create();
		var detached = new ArrayList<JsonElement>();
		high.getPcodeOps().forEachRemaining(op -> {
			if (!included.contains(op)) {
				detached.add(gson.toJsonTree(operation(op)));
			}
		});
		detached.sort(Comparator.comparing(JsonElement::toString));
		var symbols = new ArrayList<JsonElement>();
		high.getLocalSymbolMap().getSymbols().forEachRemaining(symbol ->
			symbols.add(gson.toJsonTree(symbol(symbol))));
		symbols.sort(Comparator.comparing(JsonElement::toString));

		FunctionPrototype proto = high.getFunctionPrototype();
		var prototype = new LinkedHashMap<String, Object>();
		prototype.put("model", proto.getModelName());
		prototype.put("returnType", datatype(proto.getReturnType()));
		prototype.put("returnStorage", storage(proto.getReturnStorage()));
		prototype.put("extraPop", proto.getExtraPop());
		prototype.put("varArgs", proto.isVarArg());
		prototype.put("noReturn", proto.hasNoReturn());
		var parameters = new ArrayList<Map<String, Object>>();
		prototype.put("parameterCount", proto.getNumParams());
		if (proto.isBackedByLocalSymbolMap()) {
			for (int i = 0; i < proto.getNumParams(); ++i) {
				parameters.add(symbol(proto.getParam(i)));
			}
		}
		prototype.put("parameters", parameters);
		var inventory = new LinkedHashMap<String, Object>();
		inventory.put("blocks", blocks);
		inventory.put("operationCount", operations + detached.size());
		inventory.put("detachedOperations", detached);
		inventory.put("localSymbols", symbols);
		inventory.put("prototype", prototype);
		Files.writeString(destination, gson.toJson(inventory), StandardOpenOption.CREATE_NEW);
	}

	private static Map<String, Object> operation(PcodeOp op) {
		var inputs = new ArrayList<Map<String, Object>>();
		for (int i = 0; i < op.getNumInputs(); ++i) {
			inputs.add(node(op.getInput(i)));
		}
		var row = new LinkedHashMap<String, Object>();
		row.put("sequence", sequence(op));
		row.put("opcode", op.getMnemonic());
		row.put("dead", op.isDead());
		row.put("inputs", inputs);
		row.put("output", node(op.getOutput()));
		return row;
	}

	private static List<Object> sequence(PcodeOp op) {
		var sequence = op.getSeqnum();
		return List.of(address(sequence.getTarget()), sequence.getTime(), sequence.getOrder());
	}

	private static Map<String, Object> node(Varnode node) {
		if (node == null) {
			return null;
		}
		var row = new LinkedHashMap<String, Object>();
		row.put("address", address(node.getAddress()));
		row.put("size", node.getSize());
		row.put("definition", node.getDef() == null ? null : sequence(node.getDef()));
		var high = node.getHigh();
		row.put("type", high == null ? null : datatype(high.getDataType()));
		row.put("name", high == null ? null : high.getName());
		return row;
	}

	private static Map<String, Object> symbol(HighSymbol symbol) {
		if (symbol == null) {
			return null;
		}
		var row = new LinkedHashMap<String, Object>();
		row.put("name", symbol.getName());
		row.put("type", datatype(symbol.getDataType()));
		row.put("storage", storage(symbol.getStorage()));
		row.put("pc", address(symbol.getPCAddress()));
		row.put("parameter", symbol.isParameter());
		row.put("category", symbol.getCategoryIndex());
		return row;
	}

	private static List<Map<String, Object>> storage(VariableStorage storage) {
		if (storage == null) {
			return null;
		}
		return Arrays.stream(storage.getVarnodes()).map(HighFunctionStructure::node).toList();
	}

	private static List<Object> datatype(DataType type) {
		return type == null ? null : List.of(type.getPathName(), type.getLength());
	}

	private static String address(Address address) {
		return address == null ? null : address.toString(true);
	}
}
