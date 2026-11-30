// Shapes of the data the bridge sends (see itterasshai/bridge/core_plugins/*).
// Addresses and register values are hex strings ("0x401196").

export type InferiorState = "none" | "running" | "stopped" | "exited";

export interface Reason {
  kind: "breakpoint" | "signal" | "stop" | "attach" | "edit";
  breakpoints?: number[];
  signal?: string;
}

export interface RegRow { name: string; value: string | null; changed: boolean; chain: string }
export interface RegsSlice { regs: RegRow[]; changed: string[] }

export interface Insn {
  addr: string; sym: string | null; mnemonic: string; op_str: string; size: number;
  ann: string; target: string | null; is_call: boolean; is_jump: boolean; is_ret: boolean;
  call_kind?: "user" | "plt" | "lib" | "indirect"; target_sym?: string | null;
  taken?: boolean; // a conditional jump at pc: will it jump (pwndbg's emulation)
}
export interface FuncBounds { name: string | null; start: string; end: string; from: "debug" | "symbol" | "elf" }
export interface DisasmSlice {
  pc: string; insns: Insn[]; current: number | null; anchored?: boolean;
  source: { file: string; line: number; text: string | null } | null;
  func?: FuncBounds | null;
}
export interface FuncListing { func: FuncBounds | null; addr: string; insns: Insn[]; truncated: boolean }
export interface FuncInfo { name: string; addr: string; size: number | null; kind: "user" | "crt" | "plt"; section: string }

export interface Preview { hex: string | null; ascii: string | null }
export interface FrameVar {
  name: string; kind: "arg" | "local" | "buffer"; type: string | null; size: number | null;
  addr: string | null; end: string | null; value: string | null; preview?: Preview;
  to_ret: number | null; region: string; off?: number; base?: string; changed?: boolean; static?: boolean;
  uses?: VarUse[];
}
export interface VarUse { addr: string; sym: string | null; insn: string; access: "read" | "write" | "read+write" | "addr"; line?: number; text?: string | null }
export interface OverflowHint {
  at: string; fn: string; var: string; var_size: number; len: number | null; unbounded: boolean;
  to_ret: number | null; overflow: boolean; reaches_ret: boolean;
}
export interface GlobalVar { name: string; addr: string; end: string; size: number; section: string; crt: boolean; preview?: Preview; chain?: string }
export interface FrameSlice {
  function: string | null; pc: string; rsp: string | null; rbp: string | null; cfa: string | null;
  saved_rip: string | null; saved_rbp: string | null; ret_value: string | null;
  frame: { start: string; end: string; size: number } | null; source: string;
  kind: "live" | "static"; level: number | null; note?: string;
  global_uses?: Record<string, VarUse[]>;
  vars: FrameVar[]; overflows: OverflowHint[];
  globals: { vars: GlobalVar[]; sections: { name: string; start: string; end: string; size: number }[] };
}

export type MemKind = "code" | "data" | "stack" | "heap" | "none";
export interface TeleRow {
  index: number; addr: string; value: string | null; labels: string[]; chain?: string[];
  text: string; kind: MemKind; sym?: string | null; changed?: boolean;
}
export interface StackSlice { sp: string; rows: TeleRow[] }

export interface Frame { level: number; pc: string; sym: string | null; file: string | null; line: number | null; selected: boolean }
export interface Page { start: string; end: string; perm: string; objfile: string; offset: string; kind: MemKind }

export interface BinRow { size: string; count: number; chunks: string[]; corrupted: boolean }
export interface Chunk { addr: string; size: string; flags: number; status: string; changed?: boolean }
export interface HeapSlice {
  state: "ok" | "uninitialized"; detail?: string;
  bins?: Record<string, BinRow[]>; chunks?: Chunk[]; total?: number; warning?: string | null;
  heap?: { start: string; end: string };
}

export interface Breakpoint {
  number: number; type: number; enabled: boolean; location: string | null; expression: string | null;
  condition: string | null; hits: number; temporary: boolean; addrs: string[];
}

export interface Hello {
  protocol: number; bridge: string; gdb: string; pwndbg: string | null;
  arch: { name: string | null; ptrsize: number | null }; pid: number | null; file: string | null; target?: string | null;
  state: InferiorState; stop_id: number; slices: string[]; methods: string[];
}

export interface Slices {
  regs?: RegsSlice;
  disasm?: DisasmSlice;
  stack?: StackSlice;
  backtrace?: { frames: Frame[] };
  vmmap?: { pages: Page[] };
  heap?: HeapSlice;
  frame?: FrameSlice;
  record?: { active: boolean; replaying: boolean; insns: number | null; method: string | null };
  rop?: RopSlice | null;
  [plugin: string]: unknown;
}

export interface RopValue { value: string | null; sym?: string | null; str?: string | null }
export interface RopLink {
  slot: string; value: string; kind: "gadget" | "ret" | "function"; slots: number; state: "done" | "now" | "next" | "later";
  text?: string; sym?: string | null; sets?: (RopValue & { reg: string; slot: string })[]; name?: string; args?: (RopValue & { reg: string })[];
}
export interface RopSlice { start: string; links: RopLink[]; pc: string; rsp: string }

export interface AddrInfo {
  addr: string; sym: string | null; kind: MemKind; perm: string | null; objfile: string | null; offset: string | null;
}
