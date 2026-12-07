#!/usr/bin/env node
'use strict';

// One cooperative decompilation per image. The host owns the other end of stdio
// and must restore the same in-progress command and the same query view.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { WASI } = require('node:wasi');

const retiredExit = 75;
const pageBytes = 65536;
const maxImage = 512 * 1024 * 1024;
const magic = Buffer.from('GHWASM04');
const headerSize = 104;
const deltaMagic = Buffer.from('GHDELTA1');
const deltaNativeOffset = 80;
const deltaChecksumOffset = deltaNativeOffset + headerSize;
const deltaHeaderSize = deltaChecksumOffset + 32;
const compactInterval = 64;
const deltaPageBytes = 4096;
const phases = ['rule', 'flow-instruction', 'heritage-varnode', 'term-operand', 'heritage-phi-range'];

function stateDigest(header, bytes) {
  return createHash('sha256').update(header.subarray(0, 40))
    .update(header.subarray(72)).update(bytes).digest();
}

class NativeExit extends Error {
  constructor(code) {
    super(`native engine exited with status ${code} before finishing its command loop`);
  }
}

function parseArguments(args) {
  const options = new Map();
  const known = new Set(['--module', '--checkpoint', '--after-rules', '--resume',
    '--inside-early-removal', '--after-work-units', '--status-file', '--delta-dir',
    '--materialize-base', '--materialize-work', '--materialize-destination']);
  for (let i = 0; i < args.length; i += 2) {
    const option = args[i];
    if (!known.has(option) || options.has(option) || !args[i + 1] ||
        args[i + 1].startsWith('--')) {
      throw new Error('Invalid or repeated worker argument');
    }
    options.set(option, args[i + 1]);
  }
  const deltaDir = options.get('--delta-dir');
  const materializeBase = options.get('--materialize-base');
  const materializeWork = options.get('--materialize-work');
  const materializeDestination = options.get('--materialize-destination');
  if (materializeBase || materializeWork || materializeDestination) {
    if (!deltaDir || !materializeDestination || !validCount(materializeWork) ||
        options.size !== (materializeBase ? 4 : 3)) {
      throw new Error('Materialization requires a delta directory, a work unit and an absent destination');
    }
    return { deltaDir, materializeBase, materializeWork: Number(materializeWork), materializeDestination };
  }
  const modulePath = options.get('--module');
  const checkpoint = options.get('--checkpoint');
  const resume = options.get('--resume');
  const rules = options.get('--after-rules');
  const work = options.get('--after-work-units');
  const count = rules || work;
  const inside = options.get('--inside-early-removal');
  const statusFile = options.get('--status-file');
  if (!modulePath || (rules && work) || Boolean(checkpoint) !== Boolean(count) ||
      (inside !== undefined && (!rules || inside !== 'true')) ||
      (count && !validCount(count)) || (deltaDir && !work) ||
      (checkpoint && statusFile && path.resolve(checkpoint) === path.resolve(statusFile))) {
    throw new Error('Specify a module, a distinct status destination, and one checkpoint budget');
  }
  if (statusFile && fs.existsSync(statusFile)) {
    throw new Error('Native status file destination already exists');
  }
  return { modulePath, checkpoint, resume, count: Number(count || 0), gate: work ? 2 : inside ? 1 : 0,
    statusFile, deltaDir };
}

function validCount(value) {
  return /^[1-9][0-9]{0,9}$/.test(value ?? '') && Number(value) < 2 ** 32;
}

function imageHeader(env, image, marker) {
  const header = Buffer.alloc(headerSize);
  magic.copy(header, 0);
  env.copy(header, 8);
  header.writeUInt32LE(image.memory.buffer.byteLength, 72);
  header.writeUInt32LE(image.stackSave(), 76);
  header.writeUInt32LE(image.decompiler_rule_attempts(), 80);
  header.writeUInt32LE(image.decompiler_asyncify_area(), 84);
  header.writeUInt32LE(marker.gate, 88);
  header.writeUInt32LE(image.decompiler_removals(), 92);
  header.writeUInt32LE(image.decompiler_work_units(), 96);
  header.writeUInt32LE(marker.phase, 100);
  return header;
}

function publish(target, env, image, marker) {
  const bytes = Buffer.from(image.memory.buffer);
  const header = imageHeader(env, image, marker);
  stateDigest(header, bytes).copy(header, 40);
  publishFile(target, [header, bytes]);
}

function fileDigest(bytes) {
  return createHash('sha256').update(bytes).digest();
}

function deltaDigest(header, buffers) {
  const hash = createHash('sha256').update(header.subarray(0, deltaChecksumOffset));
  for (const buf of buffers)
    hash.update(buf);
  return hash.digest();
}

class DeltaWriter {
  constructor(directory, baseDigest, bytes) {
    if (!fs.lstatSync(directory).isDirectory()) {
      throw new Error('Incremental worker needs a private checkpoint directory');
    }
    const hostMembers = new Set(['base.sha256', 'callback-suffix']);
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      if (!hostMembers.has(entry.name) || !entry.isFile())
        throw new Error('Incremental worker refuses a previous or foreign checkpoint attempt');
    }
    this.directory = directory;
    this.previous = baseDigest ?? Buffer.alloc(32);
    this.base = this.previous;
    this.saved = bytes ? Buffer.from(bytes) : null;
  }

  commit(env, image, marker) {
    const bytes = Buffer.from(image.memory.buffer);
    const native = imageHeader(env, image, marker);
    const work = native.readUInt32LE(96);
    let compact = this.saved === null || work % compactInterval === 0;
    const header = Buffer.alloc(deltaHeaderSize);
    deltaMagic.copy(header);
    this.base.copy(header, 8);
    this.previous.copy(header, 40);
    native.copy(header, deltaNativeOffset);
    let buffers = [];
    if (!compact) {
      for (let offset = 0; offset < bytes.length; offset += deltaPageBytes) {
        const end = offset + deltaPageBytes;
        const page = bytes.subarray(offset, end);
        if (end <= this.saved.length && page.equals(this.saved.subarray(offset, end)))
          continue;
        const index = Buffer.alloc(4);
        index.writeUInt32LE(offset / deltaPageBytes);
        buffers.push(index, page);
      }
      compact = buffers.length / 2 * (deltaPageBytes + 4) >= bytes.length;
    }
    if (compact) {
      header.writeUInt32LE(1, 72);
      buffers = [bytes];
    } else {
      header.writeUInt32LE(buffers.length / 2, 76);
    }
    const digest = deltaDigest(header, buffers);
    digest.copy(header, deltaChecksumOffset);
    publishFile(path.join(this.directory, `delta-${work}.bin`), [header, ...buffers]);

    // The host has finished every preceding callback before this cooperative gate.
    // It owns the commit marker joining the journal to the durable native record.
    const notice = Buffer.alloc(20);
    notice.set([0, 0, 1, 20]);
    notice.writeUInt32BE(work, 4);
    notice.writeUInt32BE(native.readUInt32LE(80), 8);
    notice.writeUInt32BE(native.readUInt32LE(92), 12);
    notice.writeUInt32BE(marker.phase, 16);
    fs.writeFileSync(1, notice);
    const reply = Buffer.alloc(1);
    if (fs.readSync(0, reply, 0, 1, null) !== 1 || reply[0] !== 65) {
      throw new Error('Host did not commit the incremental checkpoint');
    }
    this.previous = digest;
    if (compact) {
      this.saved = Buffer.from(bytes);
    } else {
      if (bytes.length > this.saved.length) {
        const expanded = Buffer.alloc(bytes.length);
        this.saved.copy(expanded);
        this.saved = expanded;
      }
      for (let i = 0; i < buffers.length; i += 2)
        buffers[i + 1].copy(this.saved, buffers[i].readUInt32LE() * deltaPageBytes);
    }
  }
}

function materialize(options) {
  const limit = options.materializeWork;
  const base = options.materializeBase ? readSnapshot(options.materializeBase) : null;
  const nativeBase = base?.subarray(0, headerSize);
  let bytes = base?.subarray(headerSize);
  if (base && (!nativeBase.subarray(0, 8).equals(magic) ||
      nativeBase.readUInt32LE(72) !== bytes.length ||
      bytes.length % pageBytes !== 0 ||
      !nativeBase.subarray(40, 72).equals(stateDigest(nativeBase, bytes)))) {
    throw new Error('Incremental base image integrity mismatch');
  }
  const first = nativeBase ? nativeBase.readUInt32LE(96) + 1 : 1;
  const initialDigest = base ? fileDigest(base) : Buffer.alloc(32);
  let previous = initialDigest;
  let native = nativeBase;
  if (limit < first) {
    throw new Error('Requested work must follow the supplied base generation');
  }
  for (let work = first; work <= limit; ++work) {
    const file = path.join(options.deltaDir, `delta-${work}.bin`);
    const record = readFile(file, deltaHeaderSize, deltaHeaderSize + maxImage);
    const header = record.subarray(0, deltaHeaderSize);
    const body = record.subarray(deltaHeaderSize);
    const current = Buffer.from(header.subarray(deltaNativeOffset, deltaChecksumOffset));
    const currentSize = current.readUInt32LE(72);
    const compact = header.readUInt32LE(72);
    const count = header.readUInt32LE(76);
    if (!header.subarray(0, 8).equals(deltaMagic) ||
        !header.subarray(8, 40).equals(initialDigest) ||
        !header.subarray(40, 72).equals(previous) ||
        !header.subarray(deltaChecksumOffset).equals(deltaDigest(header, [body])) ||
        !current.subarray(0, 8).equals(magic) ||
        (native && !current.subarray(8, 40).equals(native.subarray(8, 40))) ||
        current.readUInt32LE(88) !== 2 || current.readUInt32LE(96) !== work ||
        current.readUInt32LE(80) > work ||
        (native && (current.readUInt32LE(80) < native.readUInt32LE(80) ||
                    current.readUInt32LE(92) < native.readUInt32LE(92))) ||
        current.readUInt32LE(100) >= phases.length ||
        currentSize < (bytes?.length ?? pageBytes) || currentSize > maxImage ||
        currentSize % pageBytes !== 0 || compact > 1) {
      throw new Error(`Invalid incremental native record for work unit ${work}`);
    }
    previous = header.subarray(deltaChecksumOffset);
    if (compact) {
      if (count || body.length !== currentSize) {
        throw new Error(`Invalid compacted native record for work unit ${work}`);
      }
      bytes = body;
    } else {
      if (!bytes || count > currentSize / deltaPageBytes || body.length !== count * (4 + deltaPageBytes)) {
        throw new Error(`Invalid native page delta for work unit ${work}`);
      }
      let nextNewPage = bytes.length / deltaPageBytes;
      if (currentSize > bytes.length) {
        const expanded = Buffer.alloc(currentSize);
        bytes.copy(expanded);
        bytes = expanded;
      }
      let previousPage = -1;
      for (let offset = 0; offset < body.length; offset += 4 + deltaPageBytes) {
        const page = body.readUInt32LE(offset);
        if (page <= previousPage || page >= currentSize / deltaPageBytes || page > nextNewPage)
          throw new Error(`Invalid native page order at work unit ${work}`);
        if (page === nextNewPage)
          ++nextNewPage;
        body.copy(bytes, page * deltaPageBytes, offset + 4, offset + 4 + deltaPageBytes);
        previousPage = page;
      }
      if (nextNewPage !== currentSize / deltaPageBytes)
        throw new Error(`Missing newly allocated pages at work unit ${work}`);
    }
    native = current;
  }
  stateDigest(native, bytes).copy(native, 40);
  publishFile(options.materializeDestination, [native, bytes]);
  console.log(JSON.stringify({
    workUnits: native.readUInt32LE(96),
    ruleAttempts: native.readUInt32LE(80),
    earlyRemovals: native.readUInt32LE(92),
    phase: phases[native.readUInt32LE(100)],
    nativeImageSha256: createHash('sha256').update(native).update(bytes).digest('hex'),
  }));
  return 0;
}

function publishFile(target, buffers) {

  const parent = path.dirname(target);
  const directory = fs.mkdtempSync(path.join(parent, '.ghidra-wasm-'));
  const temp = path.join(directory, 'state');
  try {
    const fd = fs.openSync(temp, 'wx', 0o600);
    try {
      for (const bytes of buffers) {
        fs.writeFileSync(fd, bytes);
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.linkSync(temp, target);
    const parentFd = fs.openSync(parent, 'r');
    try {
      fs.fsyncSync(parentFd);
    } finally {
      fs.closeSync(parentFd);
    }
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

function readFile(source, minimum, maximum) {
  const fd = fs.openSync(source, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  let snapshot;
  try {
    const info = fs.fstatSync(fd);
    if (!info.isFile() || info.size < minimum || info.size > maximum) {
      throw new Error('Invalid native image file');
    }
    snapshot = Buffer.allocUnsafe(info.size);
    let offset = 0;
    while (offset < snapshot.length) {
      const count = fs.readSync(fd, snapshot, offset, snapshot.length - offset);
      if (!count)
        throw new Error('Native image was truncated during read');
      offset += count;
    }
    if (fs.fstatSync(fd).size !== snapshot.length) {
      throw new Error('Native image changed during read');
    }
  } finally {
    fs.closeSync(fd);
  }
  return snapshot;
}

function readSnapshot(source) {
  return readFile(source, headerSize + pageBytes, maxImage + headerSize);
}

function restore(snapshot, env, image, region, capacity) {
  const header = snapshot.subarray(0, headerSize);
  const bytes = snapshot.subarray(headerSize);
  if (!header.subarray(0, 8).equals(magic) || !header.subarray(8, 40).equals(env) ||
      !header.subarray(40, 72).equals(stateDigest(header, bytes)) || header.readUInt32LE(72) !== bytes.length ||
      header.readUInt32LE(84) !== region || bytes.length % pageBytes !== 0 ||
      bytes.length < image.memory.buffer.byteLength) {
    throw new Error('Native image identity, length or digest mismatch');
  }
  const stack = header.readUInt32LE(76);
  const occupied = bytes.readUInt32LE(region);
  if (stack % 16 !== 0 || stack > image.emscripten_stack_get_base() ||
      stack < image.emscripten_stack_get_end() || occupied <= region + 8 ||
      occupied > region + capacity || bytes.readUInt32LE(region + 4) !== region + capacity) {
    throw new Error('Native image has invalid stack state');
  }
  image.memory.grow((bytes.length - image.memory.buffer.byteLength) / pageBytes);
  new Uint8Array(image.memory.buffer).set(bytes);
  const preserved = image.decompiler_rule_attempts() >>> 0;
  const savedGate = header.readUInt32LE(88);
  const removals = header.readUInt32LE(92);
  const work = header.readUInt32LE(96);
  const phase = header.readUInt32LE(100);
  if (!work || work < preserved || work !== (image.decompiler_work_units() >>> 0) ||
      preserved !== header.readUInt32LE(80) || savedGate > 2 || phase >= phases.length ||
      (savedGate === 1 && (!preserved || !removals)) || removals !== (image.decompiler_removals() >>> 0)) {
    throw new Error('Native image has inconsistent rule count');
  }
  image.stackRestore(stack);
  return { count: preserved, gate: savedGate, removals, work, phase };
}

function publishStatus(target, state, phase, image, restored) {
  if (!target)
    return;
  const rules = image.decompiler_rule_attempts() >>> 0;
  const work = image.decompiler_work_units() >>> 0;
  const effects = image.decompiler_removals() >>> 0;
  restored ??= { count: 0, work: 0, removals: 0 };
  if (rules < restored.count || work < restored.work || effects < restored.removals) {
    throw new Error('Native work counters moved backwards');
  }
  const receipt = {
    version: 1, state, phase,
    ruleAttempts: rules, preservedRuleAttempts: restored.count, executedRuleAttempts: rules - restored.count,
    workUnits: work, preservedWorkUnits: restored.work, executedWorkUnits: work - restored.work,
    earlyRemovals: effects, preservedEarlyRemovals: restored.removals,
    executedEarlyRemovals: effects - restored.removals,
  };
  publishFile(target, [JSON.stringify(receipt) + "\n"]);
}

function execute(options) {
  const moduleBytes = fs.readFileSync(options.modulePath);
  const environment = createHash('sha256').update(magic).update('\0')
    .update(process.versions.node).update('\0').update(moduleBytes).digest();
  const module = new WebAssembly.Module(moduleBytes);

  // The module may use the three inherited descriptors. No directory or environment is supplied.
  const wasi = new WASI({ version: 'preview1', args: [], env: {}, returnOnExit: true });
  let wasm;
  let region;
  let capacity;
  let phase = 'running';
  let preserved;
  let marker;
  let descriptorStateChanged = false;
  const host = wasi.wasiImport;
  let nextBoundary = options.deltaDir ? 1 : options.count;
  let finalBoundary = options.count;
  let delta;
  const instance = new WebAssembly.Instance(module, {
    wasi_snapshot_preview1: {
      ...host,
      proc_exit(code) { throw new NativeExit(code); },
      fd_seek(...args) {
        const result = host.fd_seek(...args);
        descriptorStateChanged ||= result === 0;
        return result;
      },
      fd_close(...args) {
        const result = host.fd_close(...args);
        descriptorStateChanged ||= result === 0;
        return result;
      },
    },
    env: {
      emscripten_notify_memory_growth() {},
      decompiler_checkpoint(count, blocks, heritage, varnodes, gate, removals, work, workPhase) {
        count >>>= 0;
        work >>>= 0;
        const context = [blocks + " blocks", "heritage pass " + heritage, varnodes + " varnodes",
          (removals >>> 0) + " early removals", "host work units " + work,
          "phase " + phases[workPhase]].join(", ") +
          (gate === 1 ? ", inside RuleEarlyRemoval after opDestroy" : "");
        if (phase === 'rewinding') {
          if (count !== preserved.count || gate !== preserved.gate || (removals >>> 0) !== preserved.removals ||
              work !== preserved.work || workPhase !== preserved.phase) {
            throw new Error('Restored stack reached a different rule boundary');
          }
          wasm.asyncify_stop_rewind();
          phase = 'running';
          if (!delta || preserved === currentStart)
            process.stderr.write("resume: " + preserved.count + " preserved rule attempts, " + context + "\n");
          return;
        }
        if (!options.checkpoint || phase !== 'running' || gate !== options.gate ||
            (gate === 0 ? count !== nextBoundary :
              gate === 1 ? count < nextBoundary : work !== nextBoundary)) {
          throw new Error('Unexpected native suspension');
        }
        const memory = new DataView(wasm.memory.buffer);
        memory.setUint32(region, region + 8, true);
        memory.setUint32(region + 4, region + capacity, true);
        wasm.asyncify_start_unwind(region);
        phase = 'unwinding';
        marker = { gate, phase: workPhase };
        if (!delta || nextBoundary === finalBoundary)
          process.stderr.write("checkpoint: " + count + " completed rule attempts, " + context + "\n");
      },
    },
  });
  wasm = instance.exports;
  wasi.initialize(instance);
  const initialStackBase = wasm.emscripten_stack_get_base();
  const initialStackEnd = wasm.emscripten_stack_get_end();
  region = wasm.decompiler_asyncify_area();
  capacity = wasm.decompiler_asyncify_capacity();
  if (region < 0 || capacity < 8 || region + capacity > wasm.memory.buffer.byteLength) {
    throw new Error('Invalid native continuation area');
  }
  let currentStart;
  if (options.resume) {
    const snapshot = readSnapshot(options.resume);
    preserved = restore(snapshot, environment, wasm, region, capacity);
    currentStart = preserved;
    const prior = options.gate === 2 ? preserved.work : preserved.count;
    finalBoundary = options.count ? prior + options.count : 0;
    nextBoundary = options.deltaDir ? prior + 1 : finalBoundary;
    if (finalBoundary >= 2 ** 32) {
      throw new Error('The next rule boundary exceeds the native counter range');
    }
    if (options.deltaDir)
      delta = new DeltaWriter(options.deltaDir, fileDigest(snapshot), Buffer.from(wasm.memory.buffer));
    wasm.decompiler_configure(nextBoundary, options.gate);
    phase = 'rewinding';
    wasm.asyncify_start_rewind(region);
  } else {
    if (options.deltaDir)
      delta = new DeltaWriter(options.deltaDir, null, null);
    wasm.decompiler_configure(nextBoundary, options.gate);
  }
  for (;;) {
    wasm.decompile_hosted();
    if (phase !== 'unwinding')
      break;
    const memory = new DataView(wasm.memory.buffer);
    const occupied = memory.getUint32(region, true);
    const stack = wasm.stackSave();
    if (wasm.asyncify_get_state() !== 1 || descriptorStateChanged ||
        wasm.emscripten_stack_get_base() !== initialStackBase ||
        wasm.emscripten_stack_get_end() !== initialStackEnd ||
        stack % 16 !== 0 || stack < initialStackEnd || stack > initialStackBase ||
        occupied <= region + 8 || occupied > region + capacity ||
        memory.getUint32(region + 4, true) !== region + capacity) {
      throw new Error('Native yield did not leave a supported runtime state');
    }
    wasm.asyncify_stop_unwind();
    if (delta)
      delta.commit(environment, wasm, marker);
    if (!delta || nextBoundary === finalBoundary) {
      publish(options.checkpoint, environment, wasm, marker);
      publishStatus(options.statusFile, 'suspended',
        marker.gate === 1 ? 'inside-early-removal' : phases[marker.phase], wasm, currentStart);
      return retiredExit;
    }
    preserved = { count: wasm.decompiler_rule_attempts() >>> 0, gate: marker.gate,
      removals: wasm.decompiler_removals() >>> 0, work: nextBoundary, phase: marker.phase };
    wasm.decompiler_configure(++nextBoundary, options.gate);
    phase = 'rewinding';
    wasm.asyncify_start_rewind(region);
  }
  if (phase !== 'running') {
    throw new Error('Native image never reached its continuation boundary');
  }
  process.stderr.write(`complete: ${wasm.decompiler_rule_attempts() >>> 0} total rule attempts\n`);
  process.stderr.write("native effects: " + (wasm.decompiler_removals() >>> 0) + " early removals\n");
  process.stderr.write("host work: " + (wasm.decompiler_work_units() >>> 0) + " total work units\n");
  publishStatus(options.statusFile, 'completed', 'decompilation-complete', wasm, currentStart);
  return 0;
}

try {
  const options = parseArguments(process.argv.slice(2));
  process.exitCode = options.materializeWork ? materialize(options) : execute(options);
} catch (error) {
  process.stderr.write(`Ghidra WebAssembly decompiler: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
