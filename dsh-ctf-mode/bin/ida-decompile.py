r"""ida-decompile.py —— IDA 批量反编译/信息提取（IDAPython 8.x / Python 3.11）

用法（由 bin/ida.mjs 自动调用；也可手动）：
    idat64.exe -A -S"bin\ida-decompile.py" -L<log> <binary>
    # 输出目录可用环境变量 IDA_OUT 指定，默认 <binary>.ida/
产出：
    functions.tsv     地址 / 函数名 / 大小 / 是否反编译成功
    pseudocode.c      全部函数的 Hex-Rays 伪代码
    strings.tsv       字符串 + 引用它的函数（找 "flag / correct / wrong" 这类判定点最快）
    imports.tsv       导入表
    exports.tsv       导出表 / 入口点
    segments.tsv      段信息
    summary.txt       一句话概览（函数数 / 字符串数 / 反编译成功率）
"""
import os
import sys
import traceback

import ida_auto
import ida_bytes
import ida_entry
import ida_funcs
import ida_hexrays
import ida_nalt
import ida_segment
import idautils
import idc

try:
    import ida_kernwin
    ida_kernwin.hide_underscore_names(False)
except Exception:
    pass


def outdir():
    d = os.environ.get('IDA_OUT')
    if not d:
        d = idc.get_input_file_path() + '.ida'
    os.makedirs(d, exist_ok=True)
    return d


def safe(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except Exception:
        return None


def main():
    ida_auto.auto_wait()                     # 等自动分析结束（-A 模式下必须先等）
    d = outdir()
    ip = idc.get_input_file_path()
    have_hexrays = False
    try:
        have_hexrays = ida_hexrays.init_hexrays_plugin()
    except Exception:
        have_hexrays = False

    # ---- 1) 函数 + 伪代码 ----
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
                except Exception as e:
                    gc.write('// ---- %s @ 0x%X  (decompile failed: %s) ----\n\n' % (name, ea, e))
            if not ok:
                gc.write('// ---- %s @ 0x%X  (%d bytes)  [no pseudocode; disasm below] ----\n' % (name, ea, end - ea))
                for ins in idautils.Heads(ea, min(end, ea + 400)):
                    gc.write('//   0x%X  %s\n' % (ins, idc.generate_disasm_line(ins, 0) or ''))
                gc.write('\n')
            gt.write('%X\t%s\t%d\t%s\n' % (ea, name, end - ea, ok))

    # ---- 2) 字符串 + 引用函数 ----
    n_str = 0
    try:
        with open(os.path.join(d, 'strings.tsv'), 'w', encoding='utf-8') as f:
            f.write('addr\tlen\tstring\tref_funcs\n')
            for s in idautils.Strings():
                n_str += 1
                text = str(s)
                refs = []
                for xref in idautils.XrefsTo(s.ea, 0):
                    fn = ida_funcs.get_func(xref.frm)
                    nm = idc.get_func_name(fn.start_ea) if fn else ('0x%X' % xref.frm)
                    if nm not in refs:
                        refs.append(nm)
                f.write('%X\t%d\t%s\t%s\n' % (s.ea, s.length, text.replace('\t', ' '), ','.join(refs[:8])))
    except Exception:
        n_str = -1

    # ---- 3) 导入 ----
    try:
        with open(os.path.join(d, 'imports.tsv'), 'w', encoding='utf-8') as f:
            qty = ida_nalt.get_import_module_qty()
            for i in range(qty):
                mod = ida_nalt.get_import_module_name(i) or ('module%d' % i)
                def cb(ea, name, ordinal):
                    f.write('%s\t0x%X\t%s\n' % (mod, ea, name or ('#%d' % ordinal)))
                    return True
                ida_nalt.enum_import_names(i, cb)
    except Exception:
        pass

    # ---- 4) 导出 / 入口 ----
    try:
        with open(os.path.join(d, 'exports.tsv'), 'w', encoding='utf-8') as f:
            f.write('addr\tordinal\tname\n')
            for i, (ea, ordv, name) in enumerate(idautils.Entries()):
                f.write('0x%X\t%d\t%s\n' % (ea, ordv, name))
    except Exception:
        pass

    # ---- 5) 段 ----
    try:
        with open(os.path.join(d, 'segments.tsv'), 'w', encoding='utf-8') as f:
            f.write('name\tstart\tend\tsize\tperm\n')
            for seg in idautils.Segments():
                s = ida_segment.getseg(seg)
                if not s:
                    continue
                f.write('%s\t0x%X\t0x%X\t%d\t%s\n' % (
                    ida_segment.get_segm_name(s), s.start_ea, s.end_ea, s.end_ea - s.start_ea,
                    ida_segment.get_segm_attr(s.start_ea, idc.SEGATTR_PERM) if hasattr(idc, 'SEGATTR_PERM') else ''))
    except Exception:
        pass

    with open(os.path.join(d, 'summary.txt'), 'w', encoding='utf-8') as f:
        f.write('input      : %s\n' % ip)
        f.write('hexrays    : %s\n' % ('yes' if have_hexrays else 'NO (no decompiler)'))
        f.write('functions  : %d (decompiled %d, %.1f%%)\n' % (
            n_func, n_ok, (100.0 * n_ok / n_func) if n_func else 0))
        f.write('strings    : %d%s\n' % (n_str, ' (extract failed)' if n_str < 0 else ''))
        f.write('outdir     : %s\n' % d)

    print('[ida] %s  funcs=%d decompiled=%d strings=%d -> %s' % (ip, n_func, n_ok, n_str, d))
    idc.qexit(0)


if __name__ == '__main__':
    try:
        main()
    except Exception:
        print('[ida] FATAL:\n' + traceback.format_exc())
        idc.qexit(1)
