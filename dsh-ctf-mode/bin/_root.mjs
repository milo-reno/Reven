// _root.mjs —— 统一解析"工作区根"，防状态随 cwd 漂移
//
// 由来（2026-11-13 实测）：子代理在 `D:\ctf\exp\libsys` 里跑 bb.mjs，条目写进了
// `D:\ctf\exp\_blackboard.jsonl`；主控在模式目录里跑 digest，读到的是另一份（空）。
// 同一套工具、两个 cwd、两份状态 —— 这正是移植手册 §11.10 记过的坑，但当时只改了文档没改代码。
//
// 口径（与旧行为兼容）：
//   1. `CTF_ROOT` 环境变量优先（显式指定，永远不改）；
//   2. 否则从起始目录**向上找**"含有 exp/ 目录（或 .ctf-root 标记）"的那一层；
//   3. 找不到就退回起始目录 —— 空目录里跑仍然等价于旧行为，不会突然写到别处。
import fs from 'node:fs';
import path from 'node:path';

const MAX_UP = 12;

export function workspaceRoot(start = process.cwd()) {
  const env = process.env.CTF_ROOT;
  if (env) return path.resolve(env);
  let dir = path.resolve(start);
  for (let i = 0; i < MAX_UP; i += 1) {
    try {
      if (fs.existsSync(path.join(dir, 'exp')) || fs.existsSync(path.join(dir, '.ctf-root'))) return dir;
    } catch { /* 权限问题就当这层不算 */ }
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return path.resolve(start);
}

/** 显式 --root 优先，其次 CTF_ROOT，最后向上找。 */
export function rootFrom(argRoot) {
  if (argRoot && typeof argRoot === 'string') return path.resolve(argRoot);
  return workspaceRoot();
}
