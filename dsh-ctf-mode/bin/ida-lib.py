r"""ida-lib.py —— 用 IDA 9 的 idalib（`idapro` 模块）做批量反编译，不需要 idat.exe

为什么另起一份：本机这份 IDA 9.3 **没有 idat64.exe**，且 `idat.exe -A -S... -L...` 在本机会
直接 exit 2、什么都不打印（连 `-h` 都没输出）。而它自带 `idalib.dll` + `idalib/python/idapro`
（wheel 装进 venv 后可用），这是 Hex-Rays 为 9.x 提供的官方 headless 入口。

用法（由 bin/ida.mjs 自动调用）：
    <venv python> bin/ida-lib.py <binary>            # 输出目录用 IDA_OUT，默认 <binary>.ida/
产出与 ida-decompile.py 完全一致：
    functions.tsv / pseudocode.c / strings.tsv / imports.tsv / exports.tsv / segments.tsv / summary.txt
"""
import os
import sys
import traceback

TARGET = None
for i, a in enumerate(sys.argv[1:], start=1):
    if not a.startswith('-'):
        TARGET = a
        break

if not TARGET:
    print('[ida-lib] 用法: python ida-lib.py <binary>')
    sys.exit(2)

try:
    import idapro
except Exception as e:  # noqa: BLE001
    print('[ida-lib] 装不上 idapro（idalib 的 python 包）：%s' % e)
    print('[ida-lib] 修法：pip install "<IDA>\\idalib\\python\\idapro-*.whl" 然后 python "<IDA>\\py-activate-idalib.py" -d "<IDA>"')
    sys.exit(3)

import ida_auto
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_segment
import idautils
import idc


def outdir():
    d = os.environ.get('IDA_OUT') or (TARGET + '.ida')
    os.makedirs(d, exist_ok=True)
    return d


def main():
    if idapro.open_database(TARGET, run_auto_analysis=True) != 0:
        print('[ida-lib] open_database 失败（许可/文件问题？）')
        return 1

    d = outdir()
    ip = idc.get_input_file_path() or TARGET
    have_hexrays = False
    try:
        have_hexrays = bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        have_hexrays = False

    n_func = n_ok = 0
    with open(os.path.join(d, 'functions.tsv'), 'w', encoding='utf-8') as gt, \
         open(os.path.join(d, 'pseudocode.c'), 'w', encoding='utf-8') as gc:
        gt.write('addr\tname\tsize\tdecompiled\n')
        gc.write('// pseudocode dump of %s\n\n' % ip)
        for ea in idautils.Functions():
            n_func += 1
            name = idc.get_func_name(ea) or ('sub_%X' % ea)
            end = idc.get_func_attr(ea, idc.FUNCATTR_END) or ea
            ok = False
            if have_hexrays:
                try:
                    cf = ida_hexrays.decompile(ea)
                    if cf:
                        gc.write('// ---- %s @ 0x%X  (%d bytes) ----\n%s\n\n' % (name, ea, end - ea, str(cf)))
                        ok = True
                        n_ok += 1
                except Exception as e:  # noqa: BLE001
                    gc.write('// ---- %s @ 0x%X  (decompile failed: %s) ----\n\n' % (name, ea, e))
            if not ok:
                gc.write('// ---- %s @ 0x%X  (%d bytes)  [no pseudocode; disasm below] ----\n' % (name, ea, end - ea))
                for ins in idautils.Heads(ea, min(end, ea + 400)):
                    gc.write('//   0x%X  %s\n' % (ins, idc.generate_disasm_line(ins, 0) or ''))
                gc.write('\n')
            gt.write('%X\t%s\t%d\t%s\n' % (ea, name, end - ea, ok))

    n_str = 0
    try:
        with open(os.path.join(d, 'strings.tsv'), 'w', encoding='utf-8') as f:
            f.write('addr\tlen\tstring\tref_funcs\n')
            for s in idautils.Strings():
                n_str += 1
                refs = []
                for xref in idautils.XrefsTo(s.ea, 0):
                    fn = ida_funcs.get_func(xref.frm)
                    nm = idc.get_func_name(fn.start_ea) if fn else ('0x%X' % xref.frm)
                    if nm not in refs:
                        refs.append(nm)
                f.write('%X\t%d\t%s\t%s\n' % (s.ea, s.length, str(s).replace('\t', ' '), ','.join(refs[:8])))
    except Exception:
        n_str = -1

    try:
        with open(os.path.join(d, 'imports.tsv'), 'w', encoding='utf-8') as f:
            for i in range(ida_nalt.get_import_module_qty()):
                mod = ida_nalt.get_import_module_name(i) or ('module%d' % i)

                def cb(ea, name, ordinal, mod=mod, f=f):
                    f.write('%s\t0x%X\t%s\n' % (mod, ea, name or ('#%d' % ordinal)))
                    return True

                ida_nalt.enum_import_names(i, cb)
    except Exception:
        pass

    try:
        with open(os.path.join(d, 'exports.tsv'), 'w', encoding='utf-8') as f:
            f.write('addr\tordinal\tname\n')
            for ea, ordv, name in idautils.Entries():
                f.write('0x%X\t%d\t%s\n' % (ea, ordv, name))
    except Exception:
        pass

    try:
        with open(os.path.join(d, 'segments.tsv'), 'w', encoding='utf-8') as f:
            f.write('name\tstart\tend\tsize\tperm\n')
            for seg in idautils.Segments():
                s = ida_segment.getseg(seg)
                if not s:
                    continue
                perm = ida_segment.get_segm_attr(s.start_ea, idc.SEGATTR_PERM) if hasattr(idc, 'SEGATTR_PERM') else ''
                f.write('%s\t0x%X\t0x%X\t%d\t%s\n' % (
                    ida_segment.get_segm_name(s), s.start_ea, s.end_ea, s.end_ea - s.start_ea, perm))
    except Exception:
        pass

    with open(os.path.join(d, 'summary.txt'), 'w', encoding='utf-8') as f:
        f.write('input      : %s\n' % ip)
        f.write('hexrays    : %s\n' % ('yes' if have_hexrays else 'NO (no decompiler)'))
        f.write('functions  : %d (decompiled %d, %.1f%%)\n' % (n_func, n_ok, (100.0 * n_ok / n_func) if n_func else 0))
        f.write('strings    : %d%s\n' % (n_str, ' (extract failed)' if n_str < 0 else ''))
        f.write('outdir     : %s\n' % d)
        f.write('via        : idalib (idapro)\n')

    print('[ida-lib] %s  funcs=%d decompiled=%d strings=%d -> %s' % (ip, n_func, n_ok, n_str, d))
    return 0


if __name__ == '__main__':
    rc = 1
    try:
        rc = main()
    except Exception:
        print('[ida-lib] FATAL:\n' + traceback.format_exc())
    finally:
        try:
            idapro.close_database()
        except Exception:
            pass
    sys.exit(rc)
