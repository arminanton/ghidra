"""Regression tests for the state contract enforced on the linked WebAssembly worker."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("linked_worker_audit", Path(__file__).with_name("audit-linked.py"))
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


def fixture():
    module = ['(module']
    imports = [('env', n) for n in ('decompiler_checkpoint','emscripten_notify_memory_growth')]
    imports += [('wasi_snapshot_preview1', n) for n in
                ('proc_exit','fd_seek','fd_write','fd_read','fd_close','environ_sizes_get','environ_get')]
    module += [f' (import "{namespace}" "{name}" (func ${name}))' for namespace,name in imports]
    module += [f' (global ${n} (mut i32) (i32.const {4096 if n=="sp" else 0}))'
               for n in ('sp','base','limit','phase','data')]
    module += [' (memory $m 256 8192)', ' (table $t 9 9 funcref)', ' (tag $eh (param i32))',
               ' (data $a (i32.const 32) "test")',' (elem $b (i32.const 1) $entry)']
    def func(name, gets=(), sets=(), export=False):
        if export:
            module.append(f' (export "{name}" (func ${name}))')
        module.append(f' (func ${name}')
        module.extend(f'  (global.get ${key})' for key in gets)
        module.extend(f'  (global.set ${key} (i32.const 0))' for key in sets)
        module.append(' )')
    for name, g in (('stackSave','sp'),('emscripten_stack_get_base','base'),
                    ('emscripten_stack_get_end','limit'),('asyncify_get_state','phase')):
        func(name,gets=[g],export=True)
    func('stackRestore', sets=['sp'], export=True)
    func('initialize', sets=['base','limit'])
    for direction in ['unwind','rewind']:
        func('asyncify_start_'+direction,sets=['phase','data'],export=True)
        func('asyncify_stop_'+direction,sets=['phase'],export=True)
    return module


class AuditTests(unittest.TestCase):
    def test_accepts_reconstructible_state(self):
        report = audit.audit(line+'\n' for line in fixture())
        self.assertEqual({'data':1,'elem':1}, report['activeSegments'])

    def test_rejects_unaccounted_mutable_state(self):
        for extra in (' (global $unknown (mut i32) (i32.const 0))', ' (data $passive "test")',
                      ' (elem $passive func $entry)', '  (data.drop $a)', '  (elem.drop $b)',
                      '  (table.set $t (i32.const 0) (ref.null func))',
                      ' (import "wasi_snapshot_preview1" "clock_time_get" (func $clock))'):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                audit.audit(line+'\n' for line in [*fixture(), ' (func $extra', extra, ' )'])


if __name__=='__main__':
    unittest.main()
