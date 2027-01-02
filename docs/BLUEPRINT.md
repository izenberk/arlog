# arlog 1.0 (Rust Edition) \- Architecture & Engineering Blueprint

**ชื่อโครงการ:** arlog (อาลักษณ์-Log / Local-First Execution Ledger)  
**เวอร์ชันเป้าหมาย:** arlog 1.0 — Rust Single Binary Edition  
**ผู้จัดทำ:** Brainy Bestie & Bytey Bestie (BB)  
**สถาปัตยกรรมซอฟต์แวร์:** Pragmatic Hexagonal Architecture (Ports & Adapters) ร่วมกับ CQRS Pattern & Proof-Gated State Machine  
**รูปแบบไบนารี:** Rust Statically-Linked Single Binary (Zero-GC, Sub-Microsecond Latency, Hardware-Level Memory Safety)

---

## 1\. ภาพรวมโครงการ (Executive Summary)

**arlog** (ออกเสียง *"อาลักษณ์-ล็อก"*) คือระบบ **Local-First Execution Ledger & Human-Control Gatekeeper** สำหรับบันทึกเหตุการณ์ (Events), การเรียกใช้คำสั่ง (Tool Execution), ผลลัพธ์การแก้ไขไฟล์ (Diffs), เหตุผลการตัดสินใจเชิงสถาปัตยกรรม (Rationale) และหลักฐานการพิสูจน์ผลการทำงานระดับระบบ (Runtime Proof) ระหว่าง **Developer** และ **AI Agents** ตามแนวคิด **"Git for Execution Log"** เพื่อแก้ปัญหา **Double Blindness**:

* **Developer Blindness:** นักพัฒนาไม่ทราบว่า AI Agent ตัดสินใจทำอะไรไปบ้าง แอบรันคำสั่งอะไร ติด Loop อยู่ที่จุดไหน หรือแอบอ้างว่างานเสร็จทั้งที่ยังไม่ได้รันทดสอบจริง  
* **Agent Blindness (A2A Handoff):** AI Agent ตัวถัดไป (หรือคนละ IDE/CLI เช่น สลับจาก Cursor ไป Claude Code) ไม่ทราบบริบทและสิ่งที่ Agent ตัวก่อนหน้าลองทำไปแล้วพัง ทำให้เกิดการยิง Context ซ้ำซ้อนและสิ้นเปลือง Token

### 1.1 Explicit Non-Goals (v1.0)

* **No Network / Remote Sync (Local-First Strictly):** v1.0 มุ่งเน้นการจัดเก็บและประมวลผลบนเครื่องท้องถิ่นเท่านั้น ปราศจากการเชื่อมต่อเครือข่ายภายนอกหรือระบบ Remote Synchronization (ชะลอไป v2.0+)  
* **No Multi-Machine Message Broker / Relay:** ไม่มีการสื่อสารข้ามเครื่องหรือการใช้ Message Relay/Broker ใดๆ ในระดับระบบ  
* **No Cross-Machine End-to-End Encryption:** ไม่มีการจัดการคีย์การเข้ารหัสข้ามเครื่อง (E2EE) เพื่อความซับซ้อนที่เหมาะสม

เน้นความสมบูรณ์ของ Local Execution Ledger, กลไก A2H Control Gateways, การกรองความลับท้องถิ่น (Local Secret Redaction) และการล้างหน่วยความจำระดับฮาร์ดแวร์ (RAM Zeroization) เป็นหลัก

การเปลี่ยนผ่านจาก Go มาสู่ **Rust** ยกระดับ `arlog 1.0` ให้มีประสิทธิภาพระดับ **Systems-Grade Infrastructure** ด้วยการทำงานแบบไร้ Garbage Collector (Zero-GC), การจัดการไฟล์และหน่วยความจำแบบ RAII (ปลด Lock และล้างข้อมูลความลับใน RAM อัตโนมัติทันทีที่จบ Scope), และการประมวลผล Regex/JSON ระดับ Wire-Speed

---

## 2\. หลักการวิศวกรรม 6 เสาหลัก (6 Engineering Pillars in Rust)

```
                      [ System Core (Rust Engine) ]
             ├── 1. Robustness      (RAII POSIX Flock, WAL, Atomic Persist, Split Crash Recovery)
             ├── 2. Efficiency      (Zero-GC, Zero-Copy Serde, 90% Token Saving)
             └── 3. Distributed     (Monotonic ULID Mutex, Transactional POSIX Flock, CQRS)

                      [ Product, Security & DX ]
             ├── 4. Observability   (Plain-Text .jsonl/.md, Pipe-Friendly)
             ├── 5. Portability     (MUSL Static Single Binary ~2-4MB, Daemonless)
             └── 6. Privacy/Safety  (Local-First, Pre-Storage Regex + RAM Zeroize, panic = unwind)
```

1. **Robustness (ความทนทานระดับคอมไพเลอร์):** ป้องกันข้อมูลเสียหายด้วย POSIX File Locking (`flock` ผ่านระบบ **RAII Drop Guard** ที่รับประกันการปลดล็อกไฟล์เสมอแม้โปรเซสเกิด Panic), Write-Ahead Logging (Append-Only `.jsonl`), Atomic File Replacement, ระบบ Split Crash Recovery Policy (แยกจัดการ torn tail ชั่วคราวกับสั่ง halt หากข้อมูลกลาง log เสียหาย) และ Dual-Write Drift Reconciliation  
2. **Efficiency (ประสิทธิภาพสูงสุดไร้รอยต่อ):** เขียนและอ่านข้อมูลระดับ Sub-Microsecond ด้วย `serde_json` และ `BufWriter` ปราศจากจังหวะหยุดชะงักของ Garbage Collector (No GC Pause) พร้อมลดภาระการใช้ Token ของ LLM ลงได้สูงสุดถึง 90%  
3. **Distributed Mechanics (กลไกกระจายศูนย์ในเครื่องเดียว):** จัดลำดับเหตุการณ์ข้ามโปรเซสและ Cryptographic Hash Chaining ด้วยการเข้าสู่ Transactional POSIX Flock (LOCK\_EX) เพื่ออ่านสถานะล่าสุดจากดิสก์อย่างปลอดภัย ขณะที่ Monotonic ULID ในระดับ Intra-process ใช้ Mutex-protected generator ในการรับประกันลำดับเวลา  
4. **Observability (ความโปร่งใสตรวจสอบได้):** ข้อมูลทั้งหมดเก็บเป็น Plain-Text (`.jsonl`, `.json`, `.md`) ที่ทั้งมนุษย์และเครื่องมือมาตรฐานบน Linux (`cat`, `rg`, `jq`) เปิดอ่านได้ทันที  
5. **Portability (ความคล่องตัวสูงสุด):** คอมไพล์เป็น Single Statically-Linked Binary (ผ่าน `x86_64-unknown-linux-musl`) ขนาดเพียง \~2-4MB ทำงานแบบ Daemonless ไม่ต้องพึ่งพา Runtime หรือไลบรารีของระบบปฏิบัติการ  
6. **Privacy & Safety (ความปลอดภัยระดับฮาร์ดแวร์):** ทำงานแบบ Local-First 100% พร้อมระบบ **Redactor** สแกนด้วย DFA Regex ความเร็วสูง และใช้ Crate `zeroize` เขียนทับข้อมูลความลับ (Raw Unredacted Buffers) ใน RAM ด้วย `0` ทันทีหลังใช้งานเสร็จ โดยตั้งค่า `panic = "unwind"` เพื่อการันตีว่า RAII Drop Guards และ `Zeroizing<String>` จะทำงานได้อย่างสมบูรณ์เสมอแม้เกิด Panic

---

## 3\. สถาปัตยกรรมซอฟต์แวร์ (Pragmatic Hexagonal Architecture in Rust)

เพื่อให้ `arlog 1.0` รองรับช่องทางการสั่งงานทั้งจากมนุษย์ (CLI) และจาก AI (Lightweight MCP Server) โดยใช้ลอจิกชุดเดียวกัน และง่ายต่อการขยายไปสู่เวอร์ชันเครือข่ายในอนาคต ระบบจึงใช้ **Hexagonal Architecture (Ports and Adapters)** โดยบังคับขอบเขตผ่านระบบ Module ของ Rust และใช้ **Rust Traits** เป็นตัวกำหนดสัญญา (Contracts)

### 3.1 แผนผังสถาปัตยกรรม (Architecture Diagram)

```
[Driving Adapters: ขาเข้า]          [Core Hexagon: แกนกลาง]           [Driven Adapters: ขาออก]
(ผู้สั่งงานระบบ: มนุษย์ & AI Agent)   (Pure Rust - Zero OS/IO Knowledge)  (กลไกระดับปฏิบัติการ & ระบบไฟล์)

 +-----------------------+                                          +-------------------------+
 |      CLI Adapter      | ---+                                +--> |    FileStore Adapter    |
 |   (clap / std::env)   |    |    +-----------------------+   |    | (.jsonl, RAII Flock, 5M)|
 +-----------------------+    |    |  Inbound Port Traits  |   |    +-------------------------+
                              +--> |  (Command / Query)    |   |    +-------------------------+
                              |    |           |           |   +--> |   ULID Clock Adapter    |
 +-----------------------+    |    |           v           |   |    | (Monotonic Mutex)       |
 |      MCP Adapter      | ---+    |    Core Services &    | --+    +-------------------------+
 |  (Stdio JSON-RPC 2.0) |         |     Domain Models     |   |    +-------------------------+
 +-----------------------+         | (Enums, CQRS, State,  |   +--> |    Redactor Adapter     |
                                   |  Proof Gatekeeper)    |   |    | (Regex DFA + Zeroize)   |
                                   +-----------------------+   |    +-------------------------+
                                                               |    +-------------------------+
                                                               +--> |    Projector Adapter    |
                                                               |    |  (Markdown / YAML Gen)  |
                                                               |    +-------------------------+
                                                               |    +-------------------------+
                                                               +--> |  Verifier & Hasher      |
                                                                    | (OS Command & BLAKE3)   |
                                                                    +-------------------------+
```

### 3.2 โครงสร้างไดเรกทอรีของโปรเจกต์ (Rust Cargo Structure)

ใช้ระบบโมดูลของ Rust (`src/core` และ `src/adapters`) เพื่อแยกส่วน Core Domain ออกจาก Infrastructure อย่างเด็ดขาด:

```
arlog/
├── Cargo.toml                        # กำหนด Dependencies มาตรฐานและตั้งค่า Release Profile (LTO, strip)
├── Cargo.lock                        # ล็อกเวอร์ชัน Dependency เพื่อ Reproducible Builds 100%
└── src/
    ├── main.rs                       # จุดรวมร่าง (Dependency Injection / Static Dispatch Wiring)
    ├── lib.rs                        # เปิดเผย Module สำหรับ Integration & Concurrency Testing
    ├── error.rs                      # Unified Error Handling (ใช้ thiserror แยก Domain vs IO Error)
    │
    ├── core/                         # แกนกลางบริสุทธิ์ (ห้าม use โค้ดจาก adapters หรือ std::fs เด็ดขาด)
    │   ├── mod.rs
    │   ├── domain/                   # โครงสร้างข้อมูลหลัก (Algebraic Data Types / Structs & Enums)
    │   │   ├── mod.rs
    │   │   ├── event.rs              # Event, EventDetail (Tagged Enum), Proof & Payload schemas
    │   │   └── state.rs              # SessionState, TaskStatus, HandoffContext, Config
    │   ├── ports/                    # สัญญาการเชื่อมต่อ (Rust Traits ล้วน)
    │   │   ├── mod.rs
    │   │   ├── inbound.rs            # trait CommandPort (Write/Prove), trait QueryPort (Read)
    │   │   └── outbound.rs           # trait LedgerStore, Clock, Redactor, Projector, Hasher, ProofRunner
    │   └── services/                 # ลอจิกหลักตามแนวคิด CQRS (ใช้ Generics เพื่อ Zero-Cost Abstraction)
    │       ├── mod.rs

    │       ├── command.rs            # Write Path: Transactional LOCK_EX Scope (Lock -> Reconcile -> Read tip -> Validate -> Redact & Zeroize -> ULID/Seq -> Hash -> Append & State Update -> Unlock) & SAE Rate Guard
    │       ├── query.rs              # Read Path: get_state, get_handoff, tail_events
    │       └── replay.rs             # Audit Replay & Forkable Branch State Reconstruction
    │
    └── adapters/                     # ส่วนเชื่อมต่อโลกภายนอก (Implement Traits จาก core::ports)
        ├── mod.rs
        ├── inbound/                  # Driving Adapters (ฝั่งรับคำสั่ง)
        │   ├── mod.rs
        │   ├── cli.rs                # จัดการคำสั่ง init, goal, prove, status, tail, verify, replay, fork
        │   └── mcp.rs                # รัน Lightweight MCP Server ผ่าน Stdio (JSON-RPC 2.0)
        └── outbound/                 # Driven Adapters (ฝั่งทำงานจริงกับระบบปฏิบัติการ)
            ├── mod.rs
            ├── filestore.rs          # จัดการ .arlog/, RAII POSIX Flock, JSONL WAL, Log Rotation 5MB
            ├── clock.rs              # สร้าง Monotonic ULID และคำนวณ Lamport Sequence
            ├── redactor.rs           # สแกน PII / Secrets ด้วย DFA Regex และล้าง Buffer ด้วย Zeroize
            ├── projector.rs          # แปลง Events & State เป็น Markdown/YAML & Human Control Dashboard
            ├── hasher.rs             # คำนวณและตรวจสอบ BLAKE3 Cryptographic Hash Chain
            └── verifier.rs           # รันคำสั่งตรวจรับงานระดับ OS (std::process::Command) เพื่อสร้าง Proof
```

### 3.3 ข้อกำหนด Traits หลัก (`src/core/ports`)

ใน Rust เราสามารถใช้ **Generics (Static Dispatch)** ในระดับ Service เช่น `CommandService<S: LedgerStore, C: Clock, R: Redactor, P: Projector, H: Hasher, V: ProofRunner>` เพื่อให้คอมไพเลอร์ทำ **Monomorphization** และตัด Overhead ของ Virtual Method Table (vtable) ออกไปทั้งหมด (Zero-Cost Abstraction):

| ประเภท Port | ชื่อ Trait (`src/core/ports`) | หน้าที่หลักและ Method Signatures สำคัญ |
| :---- | :---- | :---- |
| **Inbound (Driving)** | `pub trait CommandPort` | รับคำสั่งฝั่งเขียน (Write Path): `fn init_workspace(&self) -> Result<(), ArlogError>`, `fn set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError>`, `fn append_event(&self, branch: &str, actor: &str, payload: EventDetail) -> Result<Event, ArlogError>`, `fn run_proof(&self, branch: &str, task: &str, cmd: &str, args: &[&str]) -> Result<Event, ArlogError>`, `fn request_human(&self, branch: &str, req: HumanRequestInput) -> Result<Event, ArlogError>`, `fn record_human_decision(&self, branch: &str, dec: HumanDecisionInput) -> Result<Event, ArlogError>` |
| **Inbound (Driving)** | `pub trait QueryPort` | รับคำสั่งฝั่งอ่าน (Read Path): `fn get_state(&self, branch: &str) -> Result<SessionState, ArlogError>`, `fn get_recent_events(&self, branch: &str, limit: usize, since_seq: Option<u64>) -> Result<Vec<Event>, ArlogError>`, `fn get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError>` |
| **Outbound (Driven)** | `pub trait LedgerStore` | จัดการระบบไฟล์ภายใต้ Scoped POSIX Lock ต่อ Branch (Anti-TOCTOU): `fn init(&self) -> Result<(), ArlogError>`, `fn with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError>`, `fn read_recent(&self, branch: &str, limit: usize, since_seq: Option<u64>) -> Result<Vec<Event>, ArlogError>`, `fn load_state(&self, branch: &str) -> Result<SessionState, ArlogError>` |
| **Outbound (Driven)** | `pub trait Clock` | จัดการเวลาและ ULID: `fn new_ulid(&self) -> String`, `fn utc_rfc3339(&self) -> String`, `fn unix_secs(&self) -> u64` |
| **Outbound (Driven)** | `pub trait Redactor` | กรองข้อมูลความลับพร้อม Zeroize: `fn sanitize_text(&self, raw: Zeroizing<String>) -> String`, `fn sanitize_payload(&self, payload: &mut EventDetail)` |
| **Outbound (Driven)** | `pub trait Projector` | แปลงข้อมูลเพื่อการอ่าน: `fn to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String`, `fn to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String` |
| **Outbound (Driven)** | `pub trait ProofRunner` | รันคำสั่งระดับ OS ตาม Strict Allowlist: `fn execute_proof(&self, cmd: &str, args: &[&str], timeout_secs: u64, max_output_bytes: usize) -> Result<ProofExecutionResult, ArlogError>` |

---

## 4\. โครงสร้างพื้นที่จัดเก็บข้อมูลและ CQRS (Storage & CQRS Strategy)

ข้อมูลทั้งหมดของโปรเจกต์จะถูกเก็บไว้ในโฟลเดอร์ `.arlog/` ที่ Root Directory ของโปรเจกต์ (หลักการเดียวกับ `.git/`) และยังคงความเข้ากันได้ของรูปแบบไฟล์ (Format Compatibility) 100%

### 4.1 โครงสร้างโฟลเดอร์ `.arlog/`

```
.arlog/
├── lock                                      # ไฟล์สำหรับทำ OS-level POSIX Flock ประสานงานข้ามโปรเซส
├── HEAD                                      # ตัวชี้ (Pointer) ระบุ Active Session ID และ Default Branch ปัจจุบัน
├── config.json                               # การตั้งค่าระบบ, Strict Allowlist, Hard Bounds และกฎการกรอง PII
├── quarantine/                               # สำหรับจัดเก็บ torn-tail fragments ที่เกิดจาก crash recovery
└── sessions/
    └── 2026-10-21-001/                       # แยกโฟลเดอร์ตาม Session (Session ใหม่รีเซ็ต seq = 1, prev_hash = "GENESIS")
        └── branches/
            ├── main/                         # แยก Log และ State Snapshot อิสระต่อ Branch (รองรับ Agent ทำงานขนานกัน)
            │   ├── state.json                # [Derived Snapshot] Materialized State + Persistent SAE Rate-Guard Counters
            │   ├── events.jsonl              # [Write Path / SSOT] Append-only Log (สูงสุด 5MB ต่อ Segment)
            │   ├── events.part2.jsonl        # [Write Path / SSOT] Log Rotation เก็บถาวร (Unlimited Retention)
            │   └── session.md                # [Read Path] ไฟล์สรุปเหตุการณ์ Markdown สำหรับมนุษย์อ่าน
            └── fix-retry/                    # Branch ที่แตกจาก seq = N (ผูก prev_hash เข้ากับ hash ของ parent@N)
                ├── meta.json                 # Metadata จุดแตก Branch (parent_branch, fork_seq, anchor_hash)
                ├── state.json                # Materialized State อิสระของ Branch นี้
                └── events.jsonl              # Append-only Log อิสระของ Branch นี้ (เริ่มที่ seq = N + 1)
```

### 4.2 กลยุทธ์ CQRS (Command Query Responsibility Segregation)

* **Write Path (Command):** ไฟล์ `.jsonl` ของแต่ละ Branch ทำหน้าที่เป็น Single Source of Truth (SSOT) หลัก ส่วน `state.json` ของ Branch นั้นเป็นเพียง Derived Materialized Snapshot (พร้อมสถานะ SAE Rate Guard ที่คงทนข้ามโปรเซส) การประมวลผลเป็นแบบ Transactional LOCK\_EX Sequence: (1) ขอ Exclusive LOCK\_EX พร้อม 5s timeout (2) Reconcile ความสอดคล้องของ `state.json` กับดิสก์ / Split Crash Recovery (3) อ่าน `last_seq` และ `prev_hash` ที่เป็นทางการของ Branch จากดิสก์ (4) ตรวจสอบ Invariants และ Payload Limits (5) Redact ความลับและ Zeroize RAM (6) คำนวณ BLAKE3 Canonical Hash (7) Append ลง `.jsonl` และสั่ง `fdatasync` (8) Atomic rename อัปเดต `state.json` (9) ปลด Lock  
* **Read Path (Query):** เน้นการประหยัด Token และความง่ายในการอ่าน โดยอ่านจาก `state.json` ของ Branch เป้าหมายร่วมกับเฉพาะรายการล่าสุดจาก `.jsonl` เพื่อสร้างเป็น Compact Context สำหรับส่งให้ AI Agent หรือแสดงผลเป็น Human Control Dashboard ผ่าน CLI

---

## 5\. ข้อกำหนดข้อมูลและ Type-Safe Schema (Data Specification)

จุดแข็งที่สุดของ Rust คือการใช้ **Algebraic Data Types (`enum`)** คู่กับ `#[serde(tag = "type", content = "payload", rename_all = "snake_case")]` ซึ่งทำให้ **เป็นไปไม่ได้เลยที่จะสร้าง Event ที่ประเภทและข้อมูลข้างในไม่ตรงกันตั้งแต่ตอน Compile (Make Illegal States Unrepresentable)**

### 5.1 Rust Domain Model (`src/core/domain/event.rs`)

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub schema_version: u16, // Fixed schema version (v1 = 1)
    pub id: String,          // Monotonic ULID
    pub seq: u64,            // Lamport Logical Sequence
    pub ts: String,          // RFC3339 Timestamp (UTC)
    pub session: String,     // Session ID (e.g., "2026-10-21-001")
    pub branch: String,      // Active Branch Name (default: "main")
    pub actor: String,       // e.g., "dev", "agent-coder", "arlog-verifier"
    pub prev_hash: String,   // BLAKE3 hash of the preceding event ("GENESIS" for seq 1)
    pub hash: String,        // Cryptographic digest of canonical event fields + prev_hash
    #[serde(flatten)]
    pub detail: EventDetail, // Strongly-typed tagged union
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum EventDetail {
    Intent {
        goal: String,
    },
    Rationale {
        decision: String,
        reason: String,
    },
    ToolCall {
        tool: String,
        target: Option<String>,
        cmd: Option<String>,
        exit_code: Option<i32>,
        summary: String,
        err: Option<String>,
    },
    FileDiff {
        path: String,
        added: u32,
        removed: u32,
        summary: String,
    },
    Proof {
        task: String,
        cmd: String,
        exit_code: i32,
        stage: ProofStage,     // Red (Repro Failure) or Green (Verified Fix)
        output_snippet: String,
        verified_by_os: bool,  // True when spawned directly by arlog verifier
    },
    StateUpdate {
        task: String,
        status: TaskStatus,
        evidence: Option<CompletionEvidence>, // Required when status == TaskStatus::Completed
        note: Option<String>,
    },
    HumanRequest {
        request_id: String,
        task: String,
        intent: A2HIntent,
        question: String,
        options: Vec<String>,
        blocking: bool,
    },
    HumanDecision {
        request_id: Option<String>,
        task: Option<String>,
        decision: String,
        rationale: String,
        authority_tier: AuthorityTier,
        session_id: String,
        supersedes_seq: Option<u64>,
    },
    SecurityAudit {
        violation_type: SecurityViolation,
        attempted_action: String,
        reason: String,
        suppressed_count: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum A2HIntent {
    Inform,
    Collect,
    Authorize,
    Escalate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuthorityTier {
    AgentRecorded,
    HumanCli,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityViolation {
    AllowlistDenied,
    ProofTimeout,
    ProofFailed,
    UnauthorizedHardGate,
    HumanDecisionOverrideAttempt,
    PayloadLimitExceeded,
    TornTailRecovered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProofStage {
    Red,
    Green,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskStatus {
    Pending,
    InProgress,
    Completed,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompletionEvidence {
    Proof { seq: u64 },
    HumanWaiver { decision_seq: u64 },
}
```

### 5.2 JSONL Event Output (Write Path)

เมื่อ Serialize ด้วย `serde_json::to_writer` จะได้ JSON 1 บรรทัดต่อ 1 เหตุการณ์ตรงตามมาตรฐาน:

```json

{"schema_version":1,"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":104,"ts":"2026-10-21T14:20:15Z","session":"2026-10-21-001","branch":"main","actor":"arlog-verifier","prev_hash":"b3a1f8c2...9f0c","hash":"e74d901a...21ab","type":"proof","payload":{"task":"Fix Redis Timeout","cmd":"cargo test worker_retry","exit_code":0,"stage":"GREEN","output_snippet":"test result: ok. 4 passed; 0 failed","verified_by_os":true}}

```

---

## 6\. กลยุทธ์การประหยัด Token 3 ระดับ (Token Efficiency Strategy)

เพื่อป้องกันไม่ให้ AI Agent ต้องอ่านไฟล์ `.jsonl` ดิบทั้งหมดซึ่งทำให้ Context Window เต็มและสิ้นเปลืองค่าใช้จ่าย `arlog 1.0` ใช้กลยุทธ์ 3 ระดับที่ช่วยลดการใช้ Token ลงได้สูงสุดถึง 90%:

1. **ระดับที่ 1: Storage vs. Context Separation (แยกส่วนเก็บกับส่วนใช้งาน)**  
   * บนดิสก์ (`.jsonl`) เก็บรายละเอียดครบถ้วน 100% เพื่อการตรวจสอบย้อนหลัง (Audit Trail)  
   * ตอนส่งเข้า Context ของ AI (`Projector Adapter`) ระบบจะตัด Metadata ที่ไม่จำเป็นออก และแปลงเป็นรูปแบบ YAML/Markdown ที่กระชับที่สุดโดยไม่ต้องพึ่งพา External Template Engine หนักๆ  
2. **ระดับที่ 2: Materialized State Snapshot (`state.json`)**  
   * รวบรวมสถานะปัจจุบันของโปรเจกต์ไว้ในไฟล์เดียว เช่น `current_goal`, `completed_tasks`, `pending_tasks`, `active_files`, `verified_proofs` และ `last_seq`  
   * เมื่อ Agent ตัวใหม่เริ่มทำงาน สามารถอ่านเพียง `state.json` ก็เข้าใจภาพรวมทั้งหมดได้ทันทีโดยไม่ต้องไล่อ่านประวัติตั้งแต่ต้น  
3. **ระดับที่ 3: Delta Stream Handoff (ส่งต่อเฉพาะส่วนต่างล่าสุด)**  
   * เมื่อมีการสลับการทำงานระหว่าง Agent ระบบจะแนบเฉพาะ **State Snapshot ปัจจุบัน** คู่กับ **Delta Events** (เช่น 5–10 เหตุการณ์ล่าสุด หรือเหตุการณ์ที่เกิดขึ้นหลังจาก `seq` ล่าสุดที่ Agent ตัวนั้นเคยเห็น) เท่านั้น:

```
task: Fix Redis Timeout
status: IN_PROGRESS
last_seq: 104
attempts: 2
last_error: "cargo test failed (connection refused)"
decision: "Using mock redis fallback"
modified: [src/worker.rs (+12/-3)]
latest_proof: "GREEN (seq: 104, cmd: cargo test worker_retry, exit: 0)"
```

---

## 7\. กลไก Concurrency และความปลอดภัยระดับระบบ (RAII & Fearless Concurrency)

ในสภาพแวดล้อมจริง อาจมี AI Agent หลายตัว (เช่น Cursor และ Claude Code) รันโปรเซส `arlog mcp` ของตัวเองพร้อมกัน และมีนักพัฒนารันคำสั่ง `arlog` CLI แทรกเข้ามาในเวลาเดียวกัน การใช้ Rust ช่วยยกระดับความปลอดภัยของระบบดังนี้:

### 7.1 Inter-Process Concurrency (การทำงานข้ามโปรเซสบนเครื่องเดียวกัน)

* **Transactional Lock Boundary (Anti-TOCTOU):** การทำงานข้ามโปรเซสถูกปกป้องด้วย Exclusive LOCK\_EX ที่คลอบคลุมทั้งวงจร Read-Modify-Write (ดึง `last_seq` และ `prev_hash`, ตรวจสอบความถูกต้อง, append ข้อมูล, rotate log และ atomic state rename) โดยกำหนด **Lock Wait Timeout ไว้ที่ 5 วินาที** หากขอ Lock ไม่สำเร็จภายในเวลา จะ Fail-Fast กลับไปยังผู้เรียกทันทีเพื่อป้องกันโปรเซสค้าง  
* **RAII POSIX File Locking (`rustix::fs::flock` หรือ `fs4`):**  
  * ใช้ไฟล์ `.arlog/lock` เป็นศูนย์กลางการจัดคิวระดับ OS Kernel  
  * **ข้อได้เปรียบของ Rust (RAII Drop Guarantee):** ใน Go เราต้องคอยเขียน `defer unlock()` แต่ใน Rust ตัว `FileLockGuard` จะผูกกับ **Ownership & Drop Trait** ทันทีที่ตัวแปร Guard หลุดออกจาก Scope (ไม่ว่าจะจบฟังก์ชันปกติ เกิด Early Return ด้วยเครื่องหมาย `?` หรือเกิด Stack Unwinding จาก Panic) OS Kernel และ Rust Destructor จะปลด Lock ให้โดยอัตโนมัติ 100% ป้องกันปัญหา Deadlock ค้างข้ามโปรเซสอย่างเด็ดขาด  
  * **Write Operation:** ขอ `FlockOperation::LockExclusive` (`LOCK_EX`) อนุญาตให้เขียนได้ทีละ 1 โปรเซส  
  * **Read Operation:** ขอ `FlockOperation::LockShared` (`LOCK_SH`) อนุญาตให้หลายโปรเซสอ่านพร้อมกันได้  
* **Crash-Safe Atomic Snapshot Updates:** การอัปเดตไฟล์ `state.json` และ `HEAD` จะเขียนลงไฟล์ชั่วคราว (`.arlog/state.json.tmp`) สั่ง `file.sync_all()` เพื่อบังคับลงดิสก์จริง แล้วสั่ง `std::fs::rename()` ทับไฟล์จริงเสมอ (หรือใช้ `tempfile::NamedTempFile::persist`)  
* **Crash Recovery (Split Recovery Policy & Dual-Write Reconciliation):**  
  * **Dual-Write Drift:** หากตรวจพบว่า `.jsonl` มีข้อมูลนำหน้า `state.json` ระบบจะทำการ Replay เหตุการณ์ส่วนเกินภายใต้ LOCK\_EX เพื่อปรับอัปเดต `state.json` ให้เป็นปัจจุบันก่อนรับงานเขียนใหม่  
  * **Torn Tail (การขาดท่อนท้ายไฟล์):** หากบรรทัดสุดท้ายของไฟล์ `.jsonl` เสียหายจากการถูกตัดไฟหรือถูกฆ่าโปรเซส ระบบจะย้ายบรรทัดส่วนขาดนั้นไปเก็บใน `.arlog/quarantine/` แล้ว Truncate ไฟล์กลับมาที่ Newline ล่าสุดที่สมบูรณ์ พร้อมบันทึกเหตุการณ์ `SecurityAudit` (`TornTailRecovered`) และทำงานต่อได้อัตโนมัติ  
  * **Mid-Log Corruption / Hash Mismatch:** หากเกิดความเสียหายหรือแฮชไม่ตรงกันบริเวณกลางไฟล์ Log ระบบจะทำการ **Strict Halt** ทันที และปฏิเสธการเขียนเพิ่มเติมบน Branch นั้นจนกว่าจะได้รับการตรวจสอบและแก้ไขโดยมนุษย์  
* **Log Segment Rotation (5MB) & Unlimited Retention:** เมื่อไฟล์ `.jsonl` มีขนาดเกิน 5MB ระบบจะทำการ Rotate ไฟล์ไปยัง Segment ใหม่ (`.partN.jsonl`) โดยมีนโยบาย **Unlimited Retention** เก็บไฟล์ Segment เก่าไว้ทั้งหมด เพื่อรับประกันการตรวจสอบยืนยัน Hash Chain ตั้งแต่ `GENESIS` ได้สมบูรณ์ตลอดเวลา

### 7.2 Intra-Process Concurrency (การทำงานภายในโปรเซส Rust เดียวกัน)

* **Compile-Time Thread Safety (`Send` & `Sync`):** คอมไพเลอร์ของ Rust บังคับตรวจสอบที่ระดับ Type System ว่าข้อมูลที่ใช้ข้าม Thread ในโหมด MCP จะไม่มีทางเกิด Data Race ได้เลย  
* **Monotonic ULID Generator (`Mutex<UlidGenerator>`):** ใน `Clock Adapter` จะใช้ `parking_lot::Mutex` ควบคุม ULID Generator ภายในโปรเซสเดียวกัน ขณะที่ลำดับ `seq` ข้ามโปรเซสจะไม่อ้างอิงตัวนับในหน่วยความจำ แต่คำนวณจากการอ่านสถานะดิสก์ล่าสุดภายใต้ Exclusive LOCK\_EX  
* **MCP Stdio Synchronization (`io::StdoutLock`):** ในโหมด `arlog mcp` การเขียน JSON-RPC 2.0 ออกทาง `std::io::stdout().lock()` จะได้รับ Exclusive Lock ระดับ `BufWriter` ป้องกันข้อความ JSON จากคนละงานพ่นปนกัน  
* **CLI Tail Watching (`notify` / `ctrlc`):** คำสั่ง `arlog tail -f` สามารถใช้ Inotify ระดับ Linux Kernel (ผ่าน Crate `notify`) หรือ Polling ร่วมกับการดักจับ `SIGINT` / `SIGTERM` เพื่อคืนทรัพยากรอย่างสะอาดหมดจด

---

## 8\. ระบบรักษาความปลอดภัยของข้อมูล (PII Redaction & Hardware RAM Zeroization)

นี่คือจุดที่เวอร์ชัน Rust เหนือกว่าภาษาที่มี Garbage Collector อย่างชัดเจน:

1. **Pre-Storage DFA Regex Filtering (`regex` crate):**  
   * Crate `regex` ของ Rust ใช้กลไก **Finite Automata (DFA/NFA)** ที่เดียวกับ `ripgrep` ซึ่งการันตีเวลาประมวลผลแบบ **Linear Time O(n)** เสมอ ป้องกันปัญหา **ReDoS (Regular Expression Denial of Service)** เวลาที่ AI Agent เผลอยิง Log ความยาวหลายหมื่นตัวอักษรเข้ามา  
   * ใช้ `std::sync::LazyLock` (มาตรฐานใน Rust `std` ยุคใหม่) เพื่อ Compile Regex Rules เพียงครั้งเดียวตอนเริ่มใช้งาน  
2. **Memory Zeroization (`zeroize` crate):**  
   * ในภาษาที่มี GC (เช่น Go) เมื่อเรารับ String ที่มี API Key เข้ามาทำ Redaction ตัวแปร String ดิบตัวเดิมจะยังคงลอยอยู่ใน Heap Memory จนกว่า GC จะทำงาน และอาจถูกก๊อปปี้ไปหลายจุดระหว่าง Resize Buffer  
   * ใน Rust เมื่อ `arlog` รับ Raw Input เข้ามาผ่าน CLI หรือ Stdio Buffer ก่อนส่งให้ `Redactor` เราสามารถหุ้ม Buffer นั้นด้วย `Zeroizing<String>` ทันทีที่ผ่านขั้นตอนการแปลงเป็น `[REDACTED:<TYPE>]` เสร็จสิ้น ตัวแปรต้นฉบับจะถูกเขียนทับด้วยบิต `0` ในระดับหน่วยความจำทันทีด้วยคำสั่งระดับ Compiler Intrinsics ที่ไม่ถูก Optimizer ตัดทิ้ง  
3. **รูปแบบความลับที่ตรวจจับตั้งแต่เริ่มต้น:**  
   * API Keys & Tokens (`sk-...`, `ghp_...`, AWS Access Keys, Bearer Tokens)  
   * Private Keys (`-----BEGIN ... PRIVATE KEY-----`)  
   * Connection Strings ที่มีรหัสผ่าน (`postgres://user:pass@host`)  
   * ข้อมูลส่วนบุคคล (PII) ตามที่ตั้งค่าเพิ่มเติมไว้ใน `.arlog/config.json`

### 8.1 Hard Bounds & SAE Rate Guard (Overnight Loop Protection)

เพื่อป้องกันไม่ให้การทำงานแบบอัตโนมัติค้างคืน (Overnight Autonomous Loops) ทำงานวนลูปสร้างไฟล์ขยะหรือใช้ทรัพยากรเกินขนาด ระบบกำหนด Hard Bounds และ SAE Rate Guard ดังนี้:

4. **Proof Runner Timeout:** จำกัดเวลารันคำสั่งพิสูจน์ไว้ที่ 60 วินาทีโดยมาตรฐาน (สามารถ override รายคำสั่งใน allowlist ได้ เช่น 300s) และสั่งฆ่าโปรเซสทั้งกลุ่ม (Process Group Kill) ทันทีที่หมดเวลา  
5. **Proof Output Cap:** จำกัดขนาดข้อความ Output ของ Proof ไว้ไม่เกิน 16 KB (เก็บส่วนหัวและส่วนท้ายของ Output)  
6. **Max Single Event Size:** จำกัดขนาด Event รวมไม่เกิน 64 KB หากเกินจะปฏิเสธการบันทึกพร้อมแจ้งข้อผิดพลาด  
7. **Lock Wait Timeout:** กำหนดเวลารอ Lock ไว้ที่ 5 วินาทีแบบ Fail-Fast  
8. **Log Rotation:** หมุนเวียนไฟล์ Log ที่ขนาด 5 MB ต่อ Segment พร้อมเก็บรักษาแบบ Unlimited Retention  
9. **SAE Rate Guard:** อนุญาตให้บันทึกเหตุการณ์ `SecurityAudit` ลงดิสก์ได้สูงสุด 10 ครั้งต่อหน้าต่างเวลา 60 วินาทีสำหรับแต่ละประเภทข้อผิดพลาด โดยจัดเก็บตัวนับหน้าต่างเวลาและ `suppressed_count` แบบถาวรไว้ใน `state.json` ภายใต้ Exclusive Lock เพื่อให้กฎมีผลข้ามโปรเซส (ครอบคลุมทั้ง CLI loops และ MCP restarts) หากเกินโควต้าจะปฏิเสธการเรียกใช้ต่อทันทีโดยระงับการเขียนดิสก์ซ้ำซ้อนและนับสะสมไว้ใน `suppressed_count` จนกว่าจะรีเซ็ตหน้าต่างเวลา

---

## 9\. อินเทอร์เฟซและการเชื่อมต่อ (CLI & Lightweight MCP Server)

### 9.1 CLI Commands (สำหรับนักพัฒนาและ Automation Hooks)

| คำสั่ง | ตัวอย่างการใช้งาน | รายละเอียดการทำงาน |
| :---- | :---- | :---- |
| `arlog init` | `arlog init` | สร้างโครงสร้างโฟลเดอร์ `.arlog/`, ไฟล์ `config.json`, `state.json`, สร้าง `.mcp.json` และเริ่มต้น Session แรก |
| `arlog goal` | `arlog goal "Refactor auth module"` | บันทึก Event ประเภท `intent` และอัปเดตเป้าหมายหลักใน `state.json` |
| `arlog prove` | `arlog prove --task "Fix Redis" -- cargo test` | สั่งให้ `arlog` รันคำสั่งจริงระดับ OS เพื่อเก็บ Exit Code และ Output ลง Ledger เป็นหลักฐาน (`actor: "arlog-verifier"`) |
| `arlog status` | `arlog status` | แสดงหน้าจอ **Human Control Dashboard** สรุปสถานะงาน, Rationale, FileDiff และสถานะ Proof (`[PROVEN]` vs `[UNVERIFIED]`) |
| `arlog tail` | `arlog tail -n 20 -f` | แสดงรายการ Events ล่าสุดแบบ Real-time เมื่อ AI Agent กำลังทำงานอยู่เบื้องหลัง |
| `arlog verify` | `arlog verify --branch main` | ตรวจสอบความสมบูรณ์ของ BLAKE3 Hash Chain ทุก Event ตั้งแต่ `GENESIS` จนถึงบรรทัดล่าสุด |
| `arlog replay` | `arlog replay --at 104` | จำลองและแสดงสถานะ `SessionState` รวมถึงบริบทและ Proof ที่ AI มองเห็น ณ ลำดับ `seq` ที่ระบุ |
| `arlog fork` | `arlog fork --at 104 --name fix-retry` | แตก Branch ใหม่ (Log + State Snapshot แยกอิสระ) จากลำดับ `seq` ในอดีตโดยผูก `prev_hash` เข้ากับ Event `#104` ของ Branch แม่ |
| `arlog decide` | `arlog decide --req REQ-01 --option A` | บันทึกการตัดสินใจของมนุษย์ (Tier 2 `HumanCli`) เพื่อปลดล็อก Hard Gate, เลือกแนวทางดำเนินงาน หรือออก Proof Waiver สำหรับงานที่ไม่สามารถรันคำสั่งพิสูจน์ได้ |
| `arlog approve` | `arlog approve --task "Deploy Prod"` | อนุมัติการดำเนินงานในขั้นตอนสำคัญ (Hard Gate) สำหรับงานที่ต้องการการยืนยันจากมนุษย์ |
| `arlog revoke` | `arlog revoke --seq 102` | ยกเลิกหรือแก้ไขการตัดสินใจเดิม (Tier 2 `HumanCli` Only) โดยบันทึกเหตุการณ์ใหม่ทับรายการเดิม |
| `arlog mcp` | `arlog mcp` | เปิดการทำงานในโหมด Lightweight MCP Server รอรับคำสั่ง JSON-RPC 2.0 ผ่าน `stdin`/`stdout` |

### 9.2 Lightweight MCP Server (สำหรับ AI Agents)

ทำงานแบบ **Daemonless Stdio Transport** (ใช้ Synchronous Blocking Stdio Loop ที่กิน RAM เพียง \~2MB โดยไม่จำเป็นต้องแบก Async Runtime ขนาดใหญ่อย่าง `tokio` ในเวอร์ชัน 1.0):

* **กฎเหล็กของโหมด MCP:** ห้ามใช้ `println!` พ่นข้อความทั่วไปลง `stdout` เด็ดขาด เพราะ `stdout` สงวนไว้สำหรับเฟรม JSON-RPC 2.0 เท่านั้น การพ่น Log เพื่อการวินิจฉัยต้องใช้ `eprintln!` หรือส่งออกทาง `stderr` เท่านั้น  
* **MCP Tools มาตรฐานที่เปิดให้ AI เรียกใช้:**  
  * `arlog_get_state`: ดึงข้อมูล Materialized State Snapshot ปัจจุบัน พร้อม Delta Events ล่าสุดในรูปแบบประหยัด Token  
  * `arlog_get_recent_events`: ดึงรายการเหตุการณ์ย้อนหลังตามจำนวน `limit` หรือนับจาก `since_seq` / `since_id` ที่ระบุ  
  * `arlog_append_event`: บันทึกเหตุการณ์ใหม่ (`rationale`, `tool_call`, `file_diff`, `state_update`) ลงสู่ระบบ (จะถูกบล็อกหากส่ง `status: COMPLETED` โดยไม่มี OS-verified `Proof` ที่ผ่านจริงของงานและ Branch เดียวกัน หรือ Tier 2 `HumanCli` Waiver และปฏิเสธ `ToolCall` ที่ AI รายงานเองเสมอ)  
  * `arlog_run_proof`: ให้ `arlog` รันคำสั่งตรวจรับงานระดับ OS โดยตรงตาม Strict Allowlist ใน `.arlog/config.json` (ห้ามใช้ Shell wrapper เช่น `sh -c`) และอยู่ภายใต้การจำกัดเวลาและขนาด Output หากรันไม่ผ่านหรือไม่อยู่ใน Allowlist จะถูกบันทึกเป็น `SecurityAudit` (ภายใต้การควบคุมของ SAE Rate Guard)  
  * `arlog_request_human`: ให้ AI Agent ยื่นคำร้องขอความเห็นหรือการอนุมัติจากมนุษย์ (`HumanRequest`) รวมถึงประตูอนุมัติสำคัญ (`AUTHORIZE` / `ESCALATE`)  
  * `arlog_record_decision`: สำหรับ AI Agent บันทึกข้อสรุปการตัดสินใจระดับซอฟต์ (Tier 1 `AgentRecorded`) ที่ผูกกับอัตลักษณ์ Session ปัจจุบันเท่านั้น (ไม่สามารถแก้ไข/ยกเลิกคำตัดสินเดิมของมนุษย์ หรือใช้ผ่าน Hard Gates ได้)  
  * `arlog_verify_chain`: ให้ AI Agent ตรวจสอบความถูกต้องของ Ledger ก่อนเชื่อถือบริบทที่ส่งต่อมาจาก Agent ตัวก่อนหน้า  
  * `arlog_get_branch_state`: ให้ AI Agent อ่านสถานะของ Branch ปัจจุบัน หรือสลับบริบทไปยัง Branch ที่แตกออกมาเพื่อทดลองแก้ปัญหา

---

## 10\. บันทึกการตัดสินใจทางสถาปัตยกรรม (ADR: Go Stdlib vs. Curated Rust Crates)

### ADR-001: จาก "Zero External Dependencies (Go)" สู่ "Zero Runtime Dependencies & Curated Minimal Crates (Rust)"

* **บริบท (Context):** ในภาษา Go ตัว Standard Library มีขนาดใหญ่และรวมทุกอย่างไว้แล้ว (เช่น `encoding/json`, `regexp`, `flag`) แต่ในภาษา Rust มีปรัชญาการออกแบบให้ **`std` (Standard Library) มีขนาดเล็กที่สุด** และแยกส่วนมาตรฐานอย่าง Serialization, Regex, และ OS Syscalls ออกไปดูแลในรูปแบบ Official/Community-Standard Crates  
* **การตัดสินใจ (Decision):** แทนที่จะเขียน JSON Parser หรือ Regex Engine เองตั้งแต่ศูนย์ใน Rust เราเลือกใช้ **"Curated Minimal Crates"** ที่ได้รับการยอมรับระดับอุตสาหกรรม และคอมไพล์ออกมาเป็น **Zero Runtime Dependency Binary (Statically Linked)**  
* **รายการ Crates ที่อนุญาตใน `arlog 1.0` (`Cargo.toml`):**

| หมวดหมู่ | ชื่อ Crate | เหตุผลทางวิศวกรรม |
| :---- | :---- | :---- |
| **Serialization** | `serde`, `serde_json` | มาตรฐานอันดับหนึ่งของโลก Rust ทำ Zero-Allocation Serialization ได้เร็วระดับขีดสุดของฮาร์ดแวร์ |
| **Time & Ordering** | `ulid`, `time` (หรือ `chrono`) | สร้าง Monotonic ULID และจัดการเวลามาตรฐาน RFC3339 อย่างแม่นยำ |
| **OS File Locking** | `rustix` (หรือ `fs4`) | เรียกใช้ POSIX `flock` ระดับ Linux Syscall แบบ Safe Rust (ไร้ `unsafe` code ในโปรเจกต์เรา) |
| **Security & PII** | `regex`, `zeroize` | สแกนข้อความด้วย DFA ความเร็วสูง (ปลอด ReDoS) และลบความลับออกจาก RAM ทันทีหลังจบ Scope |
| **Cryptographic Hash** | `blake3` | คำนวณ Cryptographic Hash Chaining ความเร็วระดับ SIMD รองรับ Static Binary (`musl`) โดยไม่ต้องพึ่ง OpenSSL |
| **CLI & Error** | `clap` (derive), `thiserror` | สร้าง CLI ที่แข็งแกร่งและจัดการ Error Type แยกตาม Layer อย่างชัดเจน |

* **ตั้งค่า `Cargo.toml` สำหรับ Production Binary:**

```toml
[profile.release]
opt-level = 3
lto = "fat"          # ทำ Link-Time Optimization ข้ามทุก Crate เพื่อรีดความเร็วสูงสุด
codegen-units = 1    # บีบให้คอมไพเลอร์ Optimize โค้ดทั้งก้อนพร้อมกัน
panic = "unwind"     # ใช้ Stack Unwinding เพื่อรับประกันว่า RAII Drop Guards (FileLockGuard, Zeroizing) จะทำงานสมบูรณ์เสมอ
```

### ADR-002: เลือกใช้ Synchronous I/O แทน Async (`tokio`) ใน `arlog 1.0`

* **เหตุผล:** ในเวอร์ชัน 1.0 ที่ทำงานแบบ Local File I/O และ Stdio JSON-RPC 2.0 การทำงานทั้งหมดเป็น Disk I/O และ Pipe I/O ระยะสั้นระดับ Microseconds การใช้ Synchronous `std::io` คู่กับ OS Page Cache มีความหน่วง (Latency) ต่ำกว่า ไม่ต้องเสียเวลาบูต Async Executor และทำให้ Binary มีขนาดเล็กและตรวจสอบง่ายที่สุด (สามารถเพิ่ม `tokio` \+ `tonic` เฉพาะใน Adapter ของ `arlog 2.0` เมื่อต้องการทำ gRPC Network Sync ข้ามเครื่อง)

### ADR-003: Settled Systems Trade-Offs (v1.0 Requirements Baseline)

| ประเด็นการตัดสินใจ | ตัวเลือกที่ได้รับเลือก | ทางเลือกที่ปฏิเสธ | ต้นทุนที่ยอมรับ (Cost Accepted) |
| :---- | :---- | :---- | :---- |
| **1\. Crash Recovery Strategy** | Split Recovery Policy (Quarantine Torn Tail \+ Strict Halt Mid-Log) | Strict Halt ทุกกรณี / Auto-Truncate ข้อมูลเสียหายทั้งหมด | เพิ่มความซับซ้อนในระบบจัดการไฟล์ และต้องมีโฟลเดอร์ quarantine |
| **2\. Panic Strategy** | panic \= "unwind" | panic \= "abort" | ขนาด Binary เพิ่มขึ้นเล็กน้อย แต่รับประกันความปลอดภัยระดับ RAII |
| **3\. Proof Execution Policy** | Strict Allowlist \+ Hard Bounds (60s / 16KB / Direct argv) | Unrestricted Command Execution ผ่าน Shell Wrapper | ผู้ใช้ต้องตั้งค่า Allowlist ล่วงหน้าก่อนรันคำสั่งแปลกใหม่ |
| **4\. A2H Trust Model** | Two-Tier Authority (Session-Bound Soft HD \+ CLI-Only Hard Gate) | CLI-Only ทั้งหมด / Agent มีสิทธิ์อนุมัติ Hard Gate ได้ | ต้องตรวจสอบระดับ Authority Tier ทุกครั้งที่มีการบันทึก Decision |
| **5\. SAE Flood Protection** | Persistent Rate Guard ใน `state.json` ภายใต้ Lock (10 events / 60s window \+ suppressed counter ข้ามโปรเซส) | In-memory ต่อโปรเซส / Unbounded Logging | เพิ่มฟิลด์ใน `state.json` และต้องอัปเดตดิสก์เมื่อเกิด violation |
| **6\. Log Retention** | Unlimited Segment Retention (5MB Rotation) | Rolling Deletion Cap (ลบไฟล์เก่าอัตโนมัติ) | ใช้พื้นที่ดิสก์สะสมตามระยะเวลาการใช้งานโปรเจกต์ |
| **7\. Branch & Session Isolation** | แยก Log และ State Snapshot อิสระต่อ Branch; Session ใหม่รีเซ็ต `seq = 1` / `"GENESIS"`; Fork ผูกกับ hash ของ `parent@seq` | ใช้ Log/State เดียวร่วมกันทุก Branch | เพิ่มความซับซ้อนของโครงสร้างโฟลเดอร์เพื่อรองรับ Agent ทำงานขนานกันข้าม Branch |
| **8\. Completion Proof Contract** | บังคับ OS-verified `Proof` (`verified_by_os = true`, `exit_code = 0`, ตรง task/branch) หรือ Tier 2 `HumanCli` Waiver (ปฏิเสธ `ToolCall` เสมอ) | ยอมรับ `ToolCall` ที่ AI รายงานเอง หรือห้าม Waiver ทั้งหมด | งานที่ไม่สามารถรันคำสั่งตรวจได้ต้องให้มนุษย์อนุมัติ Waiver ผ่าน CLI |

---

## 11\. แผนการพัฒนา `arlog 1.0` ด้วย Rust (Implementation Milestones)

1. **Step 1: Cargo Setup, Core Domain & Port Traits**  
   * ขึ้นโปรเจกต์ด้วย `cargo new arlog` และตั้งค่าโครงสร้าง `src/core` กับ `src/adapters`  
   * นิยาม Algebraic Data Types ใน `src/core/domain` (`Event`, `EventDetail`, `A2HIntent`, `AuthorityTier`, `SecurityViolation`, `ProofStage`, `SessionState`, `Config`)  
   * กำหนด Traits ใน `src/core/ports` (`CommandPort`, `QueryPort`, `LedgerStore`, `Clock`, `Redactor`, `Projector`, `Hasher`, `ProofRunner`) และ Error Types ใน `src/error.rs`  
2. **Step 2: Outbound Adapters (Driven Layer)**  
   * พัฒนา `clock.rs`: สร้าง Monotonic ULID Generator และตัวนับ Lamport `seq`  
   * พัฒนา `redactor.rs`: สร้างตัวกรอง `LazyLock<Regex>` สำหรับ API Keys, Secrets, PII คู่กับการล้างค่าด้วย `zeroize`  
   * พัฒนา `hasher.rs` และ `verifier.rs`: คำนวณ BLAKE3 Canonical Hash Chain และรันคำสั่ง OS ตาม Strict Allowlist พร้อมบังคับ Hard Bounds และจับกุม Security Audit  
   * พัฒนา `filestore.rs`: สร้างระบบจัดการ `.arlog/`, RAII POSIX FlockGuard (5s timeout), การเขียน `.jsonl` แบบ Transactional Scope, Split Crash Recovery Policy (ย้าย torn tail ลง quarantine), Atomic `state.json` และ Unlimited Retention Log Rotation ที่ 5MB  
   * พัฒนา `projector.rs`: สร้างตัวแปลงข้อมูลจาก JSONL/State เป็น Markdown, Compact Handoff Context และ Human Control Dashboard  
3. **Step 3: Core CQRS Services, Proof Gatekeeper & Unit Testing**  
   * พัฒนา `CommandService`, `QueryService` และ `ReplayService` ใน `src/core/services` พร้อมบังคับกฎ Proof-Gated State Machine, Two-Tier A2H Authority Gates และ SAE Rate Guard  
   * เขียน Unit Tests ทดสอบลอจิก CQRS, การบล็อกงานที่ไม่มี Proof และการล้างค่า PII ด้วย In-Memory Mock Structs ที่ Implement Outbound Traits  
4. **Step 4: Inbound Adapters (CLI & MCP) & Multi-Process Torture Test**  
   * พัฒนา `cli.rs`: สร้างคำสั่ง `init`, `goal`, `prove`, `status`, `tail`, `verify`, `replay`, `fork`  
   * พัฒนา `mcp.rs`: สร้างระบบรับ-ส่ง JSON-RPC 2.0 ผ่าน `stdin`/`stdout` สำหรับ MCP Tools ทั้งหมด  
   * ประกอบร่างทั้งหมดเข้าด้วยกันที่ `src/main.rs` และรัน Integration Test จำลอง 10 โปรเซสระดมยิง Append เข้า `.arlog/` พร้อมกันเพื่อพิสูจน์ความแข็งแกร่งของ RAII POSIX Lock และลำดับ `seq`

---

## 12\. กลไกความถูกต้องของหลักฐานและการย้อนเวลาตรวจสอบ (Tamper-Evident Hash Chaining & Deterministic Time-Travel Replay)

เพื่อให้ `arlog 1.0` ทำหน้าที่เป็น **Immutable Source of Truth** และ **กล่องดำตรวจสอบการทำงาน (Audit & Replay Black Box)** ระหว่างมนุษย์และ AI Agents ได้อย่างสมบูรณ์ จึงมีสถาปัตยกรรมส่วนขยาย 2 แกนหลัก:

### 12.1 Tamper-Evident Cryptographic Hash Chaining (ห่วงโซ่แฮชป้องกันการแก้ไขประวัติ)

* **หลักการ:** ทุก Event ที่เขียนต่อท้ายลงไฟล์ `.jsonl` จะถูกคำนวณค่าแฮชด้วยอัลกอริทึม **BLAKE3** โดยผูกเข้ากับค่าแฮชของเหตุการณ์ก่อนหน้า (`prev_hash`) ใน Branch เดียวกัน ทำให้เกิดเป็นห่วงโซ่หลักฐานที่แก้ไขย้อนหลังไม่ได้  
* **สูตรการคำนวณแฮช:**  
  `hash = BLAKE3(canonical_tuple(schema_version, id, seq, ts, session, branch, actor, detail) + prev_hash)`  
  *(การซีเรียไลซ์แบบ Canonical จะถูกล็อกสเปกไว้ที่ `schema_version: 1` เพื่อให้ผลลัพธ์การแฮชตรงกันเสมอ โดย Session ใหม่ทุกครั้งจะเริ่มที่ `seq = 1` และ `prev_hash = "GENESIS"` ส่วน Branch ที่ถูก Fork ณ `seq = N` จะผูก `prev_hash` ของ Event แรก (`seq = N + 1`) เข้ากับ `hash` ของ Event `#N` บน Branch แม่)*  
* **การรับประกันความถูกต้อง (Audit Integrity):** หาก AI Agent หรือมนุษย์แอบแก้ไข ลบ หรือแทรกบรรทัดใดๆ ในไฟล์ `.jsonl` ย้อนหลัง ค่าแฮชของเหตุการณ์ถัดไปทั้งหมดจะไม่ตรงกันทันที และคำสั่ง `arlog verify` จะระบุตำแหน่ง `seq` ที่เกิดความผิดปกติได้อย่างแม่นยำ

### 12.2 Deterministic Audit Replay & Forkable Time-Travel (`branch_id`)

แยก **Side-Effects ภายนอก** ออกจาก **State Transitions** ของระบบ เพื่อให้สามารถย้อนตรวจสอบการตัดสินใจของ AI หรือแตกไทม์ไลน์เพื่อทดลองแนวทางใหม่ได้โดยไม่ทำลายประวัติหลัก:

1. **Audit Replay Mode (Zero Token Cost, Zero Side-Effects):**  
   * ระบบสร้าง `SessionState` ย้อนหลังขึ้นใหม่ (Deterministic State Reconstruction) จนถึงลำดับ `seq` เป้าหมาย โดยดึง `ToolCall`, `Rationale` และ `Proof` เดิมที่บันทึกไว้ใน Ledger มาแสดงผล  
   * ช่วยให้นักพัฒนาตรวจสอบย้อนหลังได้ทันทีว่า ณ วินาทีนั้น AI Agent เห็นบริบทอะไรและตัดสินใจบนสมมติฐานใด โดยไม่ต้องรันคำสั่งภายนอกซ้ำและไม่เสียค่า Token เรียก LLM ใหม่  
2. **Fork / Branch Replay Mode (`branch_id`):**  
   * สามารถย้อนกลับไปยังจุด Checkpoint ใดๆ ในอดีตแล้วแตก Branch ใหม่ (`arlog fork --at <seq> --name <branch>`) โดยสร้าง **Isolated Log & State Snapshot** อิสระภายใต้โฟลเดอร์ `.arlog/sessions/<session>/branches/<branch>/` ที่ผูก `anchor_hash` กับ Event ณ `<seq>` ของ Branch แม่  
   * เปิดโอกาสให้นักพัฒนาหรือ AI Agent หลายตัวทำงานขนานกันคนละ Branch ได้โดยไม่ทับ State และไม่กระทบประวัติหลัก (`main`)

---

## 13\. กลไกพิสูจน์ผลการทำงานระดับระบบและแผงควบคุมสำหรับมนุษย์ (Evidence-Based Verification & Human-Control Gatekeeper)

ต่อยอดจากแนวคิด **"Prove It Works" (`principle-prove-it-works` จาก `pstack` โดย `@poteto`)** ที่ชี้ว่า *"งานที่ไม่ได้ผ่านการพิสูจน์ผลใน Runtime ถือว่าไม่ทราบความถูกต้อง (Unverified work has unknown correctness) และการเผา Token ไปกับการให้ AI นั่งรีวิวโค้ดแบบนามธรรมสู้การบังคับตรวจ Proof จริงไม่ได้"* ระบบ `arlog 1.0` จึงยกระดับตัวเองจากสมุดจดบันทึกทั่วไปสู่ **Active Human-Control Gatekeeper** ด้วย 4 กลไกหลัก:

### 13.1 แยก "คำกล่าวอ้างของ AI (Agent Claim)" ออกจาก "หลักฐานระดับระบบ (OS-Verified Proof)"

หากปล่อยให้ AI Agent เรียก `arlog_append_event` แล้วกรอก JSON เองว่า `"exit_code": 0` ตัว AI ยังสามารถสร้างข้อมูลเท็จ (Hallucinate / Self-Report) ได้:

* **กลไก `arlog prove` (`arlog_run_proof` ใน MCP):**  
  * แทนที่จะเชื่อคำพูดของ AI ตัวไบนารี `arlog` จะทำหน้าที่เป็นผู้รันคำสั่งตรวจสอบนั้นด้วยตัวเองผ่าน `std::process::Command` ใน `Verifier Adapter`  
  * `arlog` ดักจับค่า `exit_code` และ `stdout`/`stderr` จริงจาก OS Kernel โดยตรง นำผ่าน `Redactor` (DFA Regex) และล้าง Buffer ดิบด้วย `zeroize` ก่อนบันทึกลง `.jsonl`  
  * เหตุการณ์ที่สร้างผ่านช่องทางนี้จะถูกตีตรา `actor: "arlog-verifier"` และตั้งค่า `verified_by_os: true` พร้อมผูกแฮช `BLAKE3` ทันที  
  * **ผลลัพธ์:** มนุษย์ที่ตรวจสอบล็อกสามารถแยกแยะได้ทันทีว่าผลลัพธ์ไหนคือสิ่งที่ OS พิสูจน์แล้วจริง (`[PROVEN]`) และอันไหนคือสิ่งที่ AI แค่รายงานเข้ามาเอง

### 13.2 ล็อกสถานะการปิดงานด้วย Rust Domain Logic (Proof-Gated State Machine)

แทนที่จะพึ่งพาแค่การเขียนสั่งใน System Prompt (ซึ่ง AI อาจเพิกเฉยหรือลืมทำ) `arlog 1.0` บังคับใช้กฎเหล็กในระดับ `CommandService` (`src/core/services/command.rs`):

* **กฎ Invariant ก่อนปิดงาน (`TaskStatus::Completed`):**  
  * เมื่อมีการเรียก `StateUpdate` เพื่อเปลี่ยนสถานะงานเป็น `COMPLETED` ระบบจะตรวจสอบฟิลด์ `evidence: Option<CompletionEvidence>`  
  * ระบบยอมรับเฉพาะ 2 กรณีเท่านั้น:
    1. **`CompletionEvidence::Proof { seq }`:** ต้องชี้ไปยัง Event ประเภท `Proof` ที่มี `verified_by_os == true`, `exit_code == 0`, `stage == GREEN` และตรงกับ `task` และ `branch` เดียวกัน (**ปฏิเสธ `ToolCall` ที่ AI รายงานเองทุกกรณี**)
    2. **`CompletionEvidence::HumanWaiver { decision_seq }`:** สำหรับงานที่ไม่สามารถรันคำสั่งพิสูจน์ได้ ต้องชี้ไปยัง `HumanDecision` ระดับ Tier 2 (`HumanCli`) ที่อนุมัติ Waiver ให้กับงานนั้นอย่างชัดแจ้ง (ห้าม AI/MCP ออก Waiver เอง)
  * หากไม่มีหลักฐานที่ถูกต้องตามเงื่อนไข ตัว `CommandService` จะปฏิเสธการบันทึกและคืนค่า `ArlogError::MissingVerificationProof` ทันที

### 13.3 A2H Two-Tier Authority & Task Blocking Gate

เพื่อรักษาสมดุลระหว่างความคล่องตัวของ AI และอำนาจการควบคุมของมนุษย์ `arlog 1.0` บังคับใช้ระบบสิทธิ์ 2 ชั้นอย่างเด็ดขาด:

* **Tier 1: AgentRecorded (Soft Decisions):** AI Agent สามารถบันทึกข้อสรุปเชิงสถาปัตยกรรมผ่าน MCP (`arlog_record_decision`) ได้เฉพาะระดับ Soft Decision ที่ผูกกับอัตลักษณ์ Session ปัจจุบัน โดยไม่สามารถเขียนทับ/ยกเลิกคำตัดสินเดิมของมนุษย์ ออก Proof Waiver หรือใช้ผ่านประตูอนุมัติสำคัญได้  
* **Tier 2: HumanCli (Hard Gates & Override Authority):** เฉพาะการรันคำสั่งผ่าน CLI โดยมนุษย์เท่านั้นที่สามารถตัดสินใจปลดล็อกคำร้องประเภท `AUTHORIZE` หรือ `ESCALATE` (Hard Gates), ออก Proof Waiver สำหรับงานที่ไม่สามารถรันทดสอบได้ รวมถึงการแก้ไขหรือยกเลิกคำตัดสินเดิม (`arlog revoke`) หาก AI พยายามแอบอ้างสิทธิ์ Tier 2 ระบบจะปฏิเสธการบันทึกและพ่นเหตุการณ์ `SecurityAudit` ทันที  
* **Task Blocking Rule:** งานใดที่มีคำร้อง `HumanRequest` ในหมวด `AUTHORIZE` หรือ `ESCALATE` ค้างอยู่ จะถูกบล็อกสถานะไว้ ไม่ยอมให้ AI สลับสถานะงานเป็น `COMPLETED` จนกว่าจะมีคำสั่ง `HumanDecision` ระดับ Tier 2 จาก CLI มาปลดล็อก

### 13.4 วงจรการพิสูจน์ผล Red \-\> Green สำหรับการแก้บั๊ก (Repro-First Verification Lifecycle)

สำหรับงานแก้ไขข้อผิดพลาด (Bug Fix) ระบบรองรับการบันทึกหลักฐานคู่ขนาน 2 ระยะผ่าน `ProofStage`:

| ลำดับเหตุการณ์ (`seq`) | ประเภท Event | สิ่งที่ถูกบันทึกใน `.arlog/` | ความหมายต่อมนุษย์ที่คุมงาน |
| :---- | :---- | :---- | :---- |
| `seq: 101` | `Proof (RED)` | `cargo test auth_timeout` \-\> `exit_code: 101` | พิสูจน์ว่าสามารถจำลองบั๊ก (Reproduce) ให้พังได้จริงก่อนเริ่มแก้ |
| `seq: 102` | `Rationale` | `"เพิ่ม fallback timeout ที่ 5 วินาที"` | เข้าใจเหตุผลเชิงสถาปัตยกรรมที่ AI เลือกใช้วิธีนี้ |
| `seq: 103` | `FileDiff` | `src/auth.rs (+14 / -2)` | เห็นขอบเขตไฟล์และจำนวนบรรทัดที่ถูกแตะต้อง |
| `seq: 104` | `Proof (GREEN)` | `cargo test auth_timeout` \-\> `exit_code: 0` | พิสูจน์ด้วยคำสั่งเดิมว่าหลังแก้โค้ดแล้วเทสต์รันผ่านจริง |
| `seq: 105` | `StateUpdate` | `status: COMPLETED (evidence: Proof { seq: 104 })` | ปิดงานอย่างสมบูรณ์พร้อมอ้างอิงหลักฐานหมายเลข `#104` |

### 13.5 แผงควบคุมการตรวจรับงานสำหรับมนุษย์ (`arlog status` Human Control Dashboard)

ลดเวลาที่มนุษย์ต้องนั่งไล่อ่านแชทยาวเหยียด และไม่ต้องเสีย Token ให้ AI อีกตัวมานั่งทำ Code Review ซ้ำซ้อน เมื่อนักพัฒนาพิมพ์ `arlog status` ตัว `Projector Adapter` จะแสดงผลสรุป **Rationale \+ Diff \+ Proof** ให้ตัดสินใจได้ในเสี้ยววินาที:

```
=== ARLOG HUMAN CONTROL DASHBOARD (Session: 2026-11-18-001 | Branch: main) ===
Goal: Fix Redis Connection Timeout in Worker

[Task Status]
✅ Fix Redis Timeout (COMPLETED)
   ├─ Rationale : ใช้ mock fallback เมื่อ connection refused (#102)
   ├─ Modified  : src/worker.rs (+12/-3) (#103)
   └─ Proof     : [VERIFIED BY ARLOG] `cargo test worker_retry` (exit: 0, seq: #104, hash: e74d90...)

⚠️ Refactor Config Loader (IN_PROGRESS - UNVERIFIED)
   ├─ Modified  : src/config.rs (+45/-10) (#106)
   └─ Proof     : [NONE] ยังไม่มีหลักฐานการรันทดสอบ

[Pending Human Gates]
❓ [REQ-01] Deploy Prod Migration - AUTHORIZE (Blocking Task: #107)

[Security Audit Alerts]
🛡️ 1 AllowlistDenied violation detected (1 suppressed count)
```

* **การควบคุมโดยมนุษย์ (Human Intervention):** หากนักพัฒนาพบจาก Dashboard ว่า AI แก้ไฟล์ผิดทิศทางหรือพยายามเดาสุ่มโดยไม่มี Proof นักพัฒนาสามารถสั่งหยุด AI แล้วรัน `arlog fork --at 104 --name clean-retry` เพื่อตัดตอนให้ AI กลับไปเริ่มทำงานใหม่จากจุดล่าสุดที่มี Proof ยืนยันความถูกต้องได้ทันที

---

## 14\. แผนการพัฒนาต่อยอด: Orchestration-First (`v1.3`) สู่ Cross-Machine (`v2.0`)

> **[SUPERSEDED — `v1.4` Back to Core (`docs/adr/0007-v1-4-back-to-core.md`)]**
> แนวทาง 3-Seat Orchestration Governance ใน §14.1–§14.2 (`OrchestrationMode`, `AutonomousRunGrant`, `--role`/`ARLOG_ROLE`, Step Contract, `arlog_submit_audit_verdict`) ถูกเก็บถาวรไว้ที่แท็ก `archive/v1.3-orchestration` และถอดออกจาก `main` ใน `v1.4.0` เพื่อย้อนกลับสู่แกนหลัก 2-Seat (`HumanCli` + Driver Agent) ตาม Engineering Pillars ทั้ง 6 ข้อ โดยคงไว้เฉพาะ **Cross-Session Context Bus** (`status --task`, `spec_path`/`context_files`/`depends_on`), **Single-Writer Task Claims** (Pillar 3) และการปรับปรุงแกนหลักจาก Slice 20 ส่วนทิศทาง **Cross-Machine (`v2.0`)** ใน §14.3 ยังคงเป็นเป้าหมายระยะถัดไป

หลังจาก `arlog v1.2.0` ส่งมอบแกนหลัก Local-First Execution Ledger, Multi-Proof Suites, Git-Bound Stale-Proof Guard (`GitStateBinding`), Session Rollover, Bundled `arlog-ops` Skill และ Read-Only MCP Audit Digest (`arlog_get_audit_digest` / `arlog_get_proof_detail`) ครบถ้วนแล้ว แผนการยกระดับต่อจากนี้กำหนดลำดับอย่างชัดเจนเป็น **2 ระยะต่อเนื่อง: Orchestration-First (`v1.3`) ก่อน แล้วจึงขยายสู่ Cross-Machine (`v2.0`)**

### 14.1 เหตุผลเชิงสถาปัตยกรรมของการเรียงลำดับ (Why Orchestration Before Cross-Machine)

1. **ล็อกสัญญาข้อมูลและบทบาทก่อนตรึง Network Protocol:** ระบบ AI Orchestration ต้องกำหนดสัญญาการส่งต่อบริบทแบบเจาะจงราย Task, สิทธิ์ตามบทบาท (Master / Implementer / Read-Only Auditor) และ Step Contract ให้ลงตัวก่อน หากทำ Cross-Machine MCP Server/Client ก่อนจะต้องแก้โปรโตคอลเครือข่ายและ Auth Scope ซ้ำสองรอบ
2. **คงความเรียบง่ายแบบ Local-First & Sync (สอดคล้อง ADR-002):** `v1.3` ทำงานบน Hexagonal Core เดิมทั้งหมดโดยไม่ต้องเพิ่ม Async Runtime (`tokio`), ระบบยืนยันตัวตนผ่านเครือข่าย หรือการจัดการ Conflict ข้ามเครื่อง
3. **ใช้ `v1.3` เป็นตัวเร่งสร้าง `v2.0` (Self-Dogfooding Leverage):** การมี Master → Sub-Agent Orchestration และ Context Bus ที่ประหยัด Token ก่อน จะช่วยลดต้นทุนและเพิ่มคุณภาพในการพัฒนา `v2.0` ซึ่งมีความซับซ้อนสูงกว่ามาก

### 14.2 ระยะที่ 1 — `v1.3`: Local AI Orchestration & Cross-Session Context Bus

ยกระดับ `arlog` จาก Ledger บันทึกประวัติ ให้ทำหน้าที่เป็น **Context Bus & Deterministic Phase Gate** สำหรับทั้งโหมด **Human-as-Orchestrator** (มนุษย์ปิด-เปิด Session ตามเฟส) และโหมด **Master Agent → Sub-Agents** บนเครื่องเดียวกัน:

```
Orchestrator (Human / Master Agent)
  │  ถือเฉพาะ: Goal, Roadmap, Task State, Spec/Artifact Pointers
  │
  ├── [Worker A: Architect]   (req-analyzer -> jit-spec)
  │     Input:  Goal + Task-Scoped Handoff + Core Contracts
  │     Output: LOCKED Spec + Rationale (จบ Session ทิ้ง Q&A Transcript)
  │
  ├── [Worker B: Implementer] (spec-implement)
  │     Input:  LOCKED Spec + AGENTS.md + Target Files เท่านั้น
  │     Output: Code/Tests + OS-Verified ProofSet (จบ Session ทิ้ง Debug Chatter)
  │
  └── [Worker C: Auditor]     (redteam-review ผ่าน `arlog mcp --read-only`)
        Input:  LOCKED Spec + `git diff` + `arlog_get_audit_digest`
        Output: Findings / PASS Rationale -> Orchestrator ปิดงาน `COMPLETED`
```

**ความสามารถหลักเป้าหมายใน `v1.3` (Additive, Zero-Breaking, Sync-Only):**

* **Task-Scoped Context Packet (`arlog_get_state` / Task Projection):** คืนค่า Handoff ขนาดกะทัดรัด (~1–2 KiB) เฉพาะบริบทของ Task เป้าหมาย (Active Goal, Tier-2 Decisions, Latest Rationale, Spec/Artifact Pointers, Open Gates, Latest Proof) โดยตัดประวัติ Completed Tasks และ Proof `RED` เก่าๆ ออก เพื่อให้ Sub-Agent รับเฉพาะสิ่งที่ต้องใช้จริง
* **Structured Task Context Pointers:** รองรับการผูก Path เป้าหมาย (`spec_path`, `context_files`, `depends_on` หรือโครงสร้างเทียบเท่า) บน Task เพื่อให้ Master ส่งเพียง Task ID แล้ว Sub-Agent รู้จุดเริ่มต้นทันทีโดยไม่ต้องไล่ค้นหาทั้ง Repository
* **Opt-in Proof-Gated Step Contract:** บังคับลำดับเฟสใน Domain Layer แบบเลือกเปิดใช้ได้ (เช่น `SPEC_LOCKED` → `IMPLEMENTED` [มี `ProofSet(GREEN)`] → `AUDITED` [มี Read-Only Audit Rationale] → `COMPLETED`) เพื่อให้ Master Agent ตัดสินใจ Dispatch Sub-Agent ตัวถัดไปได้แบบ Deterministic จากสถานะใน `arlog` โดยไม่พึ่งพามาร์กดาวน์อิสระ
* **Role-Aligned MCP Capabilities & Slim Onboarding:** แยกสิทธิ์/บริบทระหว่าง Orchestrator, Implementer และ Read-Only Auditor ชัดเจน พร้อมลด Cold-Start Token ของ Skill เมื่อ Spawn หลาย Sub-Agents

### 14.3 ระยะที่ 2 — `v2.0`: Cross-Machine MCP Server/Client & Multi-Machine Sync

> **[SHIPPED — `v2.0.0` (`docs/adr/0008-v2-cross-machine-architecture.md`) & `v2.1.0` (`docs/adr/0009-v2-1-zero-knowledge-relay-architecture.md`)]**
> Cross-Machine Identity/Ed25519 Attestation, `EnvFingerprint`, E2EE `ARLOGBN2` Bundles, Immutable Auto-Fork Reconciliation, Daemonless Git Orphan-Ref Sync (`v2.0.0`) และ Zero-Knowledge Live Sync Relay (`arlog serve`) + Foreground Watcher (`arlog sync watch`) (`v2.1.0`) ถูกส่งมอบครบถ้วนโดย **ไม่เพิ่ม Async Runtime (`tokio`)** และคง `arlog mcp` ให้เป็น Offline-Only 100%

เมื่อสัญญา Orchestration และ Context Packet ใน `v1.3` เสถียรแล้ว จึงขยายสู่การทำงานข้ามเครื่อง (ทั้งกรณีนักพัฒนาสลับเครื่องทำงาน และกรณี Master Agent บนเครื่องหนึ่งสั่งงาน Worker Agents บนอีกเครื่องหนึ่ง) โดยต้องยึดหลักประกันความปลอดภัยและความถูกต้องของหลักฐานเดิมไว้อย่างเคร่งครัด:

* **Proof & Git Locality Boundary (ข้อจำกัดสำคัญ):** `arlog_run_proof` (`verified_by_os = true`) และ `GitStateBinding` (`HEAD` + BLAKE3 Working-Tree Digest) ต้องรันบนเครื่องที่มีซอร์สโค้ดและ Git Working Tree จริงเท่านั้น ดังนั้นสถาปัตยกรรม Cross-Machine MCP ต้องแยก **Local Verifier/Workspace Client** ออกจาก **Central/Peer Ledger Server** พร้อมกลไก **Cryptographic Client Attestation / Signed Proof Envelope** แทนการยอมรับผล Proof แบบลอยๆ ผ่านเครือข่าย
* **Isolated Network Adapter (คง Hexagonal Purity & ADR-002):** เพิ่ม Async Transport (`tokio` + Streamable HTTP / gRPC / mTLS ตาม ADR เฉพาะของ `v2.0`) เฉพาะใน Inbound/Outbound Adapter Layer โดยไม่รั่วไหลเข้า `src/core/` และยังคงโหมด Local Stdio/CLI ทำงานแบบ Offline-First ได้ 100%
* **Branch-Scoped Multi-Machine Sync & Auth Tiers:** ป้องกันการชนกันของ Linear BLAKE3 Hash Chain (`prev_hash` → `seq`) ด้วยโมเดล Branch-per-Machine / Explicit Sync-or-Single-Writer Lease ที่ชัดเจน ควบคู่กับ Role-Scoped Auth Tokens (แยกสิทธิ์ Read-Only Auditor, Tier-1 Worker Agent และ Tier-2 Human Operator) และการเข้ารหัส Zero-Knowledge / E2EE สำหรับ Payload ที่ส่งออกนอกเครื่อง

---

## 15\. การยกระดับ Proof Security & Verification Integrity (`v2.2.0` — Shipped)

`v2.2.0` (Slices 30–31, **Zero New Crates** — สอดคล้อง ADR-001 และ ADR-0009) เพิ่มมาตรการป้องกันระดับระบบ 2 ชั้นสำหรับ Machine-Local `.arlog/config.json` (ไม่ถูก sync ข้ามเครื่อง) พร้อมคงความเข้ากันได้ของห่วงโซ่ BLAKE3 สำหรับ Ledger `v1.0–v2.1` แบบ 100% ผ่านฟิลด์แบบ Additive (`#[serde(default, skip_serializing_if = ...)]`)

### 15.1 Configurable Proof Environment Scrubbing (`proof_env` — Slice 30)

ปิดช่องทางที่ความลับใน Shell ของเครื่อง Host (เช่น `OPENAI_API_KEY`, `AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`, `ARLOG_PASSPHRASE`) ถูกส่งต่อเข้า Child Process ของ `arlog_run_proof` / `arlog_run_proof_suite` / `arlog prove` หรือ Toolchain Probe (`OsEnvironmentProvider`) แล้วรั่วลง `Proof.output_snippet`:

* **Machine-Local Config (`.arlog/config.json` -> `proof_env`, `#[serde(deny_unknown_fields)]`):**
  * `mode`: `"scrub"` *(default)* หรือ `"inherit"` (escape hatch สำหรับ Legacy Repo — บันทึก `env_scrubbed: false`, ละเว้น `env_passed_keys` เพื่อไม่ให้ชื่อตัวแปรบน Host รั่วลง Ledger, และแจ้งเตือน `PROOF_ENV_UNSCRUBBED` ระดับ `MEDIUM` ใน `arlog_get_audit_digest`)
  * `passthrough`: รายชื่อตัวแปร exact ASCII (`<= 64` รายการ, `<= 128 B` ต่อชื่อ) ที่อนุญาตเพิ่มเติมเหนือ Safe Baseline; `arlog init --preset <rust|go|node|python>` เติมตัวแปรเฉพาะ Stack ให้อัตโนมัติ (`rust`: `CARGO_TARGET_DIR`, `RUSTUP_TOOLCHAIN`, `SCCACHE_DIR`; `go`: `GOCACHE`, `GONOSUMDB`, `GOPROXY`, `GOROOT`; `node`: `NODE_ENV`, `NPM_CONFIG_CACHE`, `NVM_DIR`, `PNPM_HOME`; `python`: `PIP_CACHE_DIR`, `PYTHONPATH`, `UV_CACHE_DIR`)
  * `extra_deny`: รายชื่อ exact หรือ Wildcard เดี่ยวต้น/ท้าย (`AWS_*`, `*_SECRET` ที่ยาวอย่างน้อย 2 ตัวอักษร, `<= 64` รายการ) เพื่อตัดตัวแปรออกทั้งในโหมด `scrub` และ `inherit`
* **Backward-Compatible Safe Baseline (25 ตัวแปร + Windows Roots):** คงตัวแปรเดิมทั้ง 22 ตัว (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TEMP`, `TMP`, `TERM`, `LANG`, `LC_ALL`, `TZ`, `NO_COLOR`, `CI`, `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`, `GOMODCACHE`, `VIRTUAL_ENV`, `NODE_PATH`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`) บวก `LC_CTYPE`, `SSL_CERT_FILE`, `SSL_CERT_DIR` (และ `USERPROFILE`, `SYSTEMROOT` บน Windows) เพื่อไม่ให้โปรเจกต์ที่อัปเกรดจาก `v1.x–v2.1` พังโดยไม่คาดคิด
* **Non-Bypassable Hard Deny Floor:** บล็อกแบบ Case-Insensitive เสมอทั้งโหมด `scrub` และ `inherit` (และปฏิเสธ Fail-Fast ตอนโหลด Config หากใส่ใน `passthrough`): `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `CDPATH`, `ARLOG_PASSPHRASE` พร้อมตัด Non-UTF-8 Keys แบบ Fail-Closed ที่ขอบ OS Adapter
* **Hexagonal Boundary & Provenance:**
  * `src/core/domain/policy.rs` (Zero OS deps): นิยาม `ProofEnvPolicy`, `ProofEnvMode`, และ `resolve_allowed_env<V>` (Generic เหนือ Value เพื่อส่งผ่าน `OsString` ที่ขอบ OS โดยไม่เสียค่า Non-UTF-8)
  * `OsProofVerifier` และ `OsEnvironmentProvider` ใช้ Policy ชุดเดียวกัน (พร้อม `LC_ALL=C`/`LANG=C` สำหรับ Probe) เพื่อไม่ให้ Toolchain ที่ Fingerprint กับ Toolchain ที่รัน Proof จริงคลาดเคลื่อนกัน
  * บันทึกเฉพาะชื่อคีย์ที่ส่งผ่านลง `EventDetail::Proof` (`env_scrubbed: Option<bool>`, `env_passed_keys: Vec<String>` เรียงลำดับ/ไม่ซ้ำ, `<= 128` คีย์ / `<= 2,048 B` รวม, เฉพาะเมื่อ `env_scrubbed == Some(true)`) — **ห้าม**เก็บค่า (Values) ลง Ledger เด็ดขาด
  * แสดง `env_scrubbed`, `env_passed_keys` และ Ephemeral `hint` (เมื่อ `RED` + `scrub`) ผ่าน `arlog_run_proof`, `arlog_run_proof_suite`, `arlog_get_proof_detail` และ `arlog prove` stderr โดยไม่แก้ไข `output_snippet` ที่บันทึกใน Ledger

### 15.2 Required Suite Completion Gate (`required_completion_suite` — Slice 31)

ป้องกัน AI Agent ทำ Reward Hacking ตอนปิด Task เป็น `COMPLETED` ทั้งแบบ Cherry-Picking คำสั่งเบา (เช่น ส่งแค่ `cargo check`) และแบบ Fail-Fast Partial Suite (ส่งเฉพาะ Step 1 ที่ผ่านหลัง Step 2 พัง):

* **Config & Fail-Fast Validation (`.arlog/config.json`):**
  * ฟิลด์ `required_completion_suite: Option<String>` (ค่าเริ่มต้น `null` สำหรับ `arlog init` ทั่วไปและ Config เดิม; `arlog init --preset <rust|go|node|python>` ตั้งเป็น `"default"` ให้ตรงกับ Starter Suite ของ Preset)
  * ตอนโหลดหรือแก้ Config (`Config::validate` / `arlog allowlist add|remove`) ตรวจสอบแบบ Fail-Fast (Exit Code `2`) ว่า Suite เป้าหมายมีอยู่จริง มีอย่างน้อย 1 Step และทุก Step ผ่าน Shared Pure Allowlist Matcher (`allowlist_permits_command`, ห้าม Wildcard `*` หรือ Blank Prefix)
* **Canonical Command Identity (`cmd_blake3`) & Order-Independent Coverage:**
  * แทนที่จะเทียบจาก Display String `cmd` ที่ถูก Redact/ตัดทอนที่ 256 B ระบบคำนวณ BLAKE3 ผ่าน `Hasher::compute_bytes_hash` เหนือ Byte Encoding แบบ Domain-Separated & Length-Prefixed (`arlog-proof-cmd-v2.2\0 || lp(program) || len(args) || lp(arg)*`) แล้วบันทึกเป็นฟิลด์ Additive `EventDetail::Proof.cmd_blake3: Option<String>` (64-char lowercase hex)
  * ลำดับความสำคัญที่ Write Time (`CommandService::validate_completion_evidence`):
    1. **Tier-2 Human Proof Waiver** (`arlog decide --task <T> --waive-proof ...`) ชนะเสมอ (ใช้กับ Docs-Only / Exception Slices)
    2. **`required_completion_suite`:** ทุก Distinct Step ใน Suite ต้องถูกครอบคลุมด้วย OS-Verified `GREEN` Proof ที่ไม่ Stale, อยู่หลัง `last_failed_proof_seq`, และตรงกับ `GitStateBinding` ปัจจุบัน (Clean หรือ Dirty ชุดเดียวกัน) ไม่ว่าจะรันผ่าน `arlog_run_proof_suite` หรือรันแยกทีละคำสั่งสลับลำดับ (Suite ที่มี 1 Step ยอมรับ `CompletionEvidence::Proof` เดี่ยว; Proof เก่า `v1.0–v2.1` ที่ไม่มี `cmd_blake3` จะ Fail Closed ที่ Write Time)
  * หากขาด Step ใด → ปฏิเสธการเขียนด้วย Domain Error `REQUIRED_SUITE_INCOMPLETE` (CLI Exit `1` / MCP JSON Error ที่มี `required_suite`, `missing_steps` จำกัด `<= 16` รายการ, และ `remediation`)
* **Replay Purity, Cross-Machine Audit & Agent Visibility:**
  * `arlog verify` และ `arlog replay` **ไม่**อ้างอิง `required_completion_suite` เพื่อคง Deterministic Replay จาก `events.jsonl` 100%
  * `arlog_get_audit_digest` ตรวจสอบความครบถ้วนของ `COMPLETED` Tasks ในช่วง Scoped (`task`, `since_seq`) พร้อมตรวจ Envelope, BLAKE3, Ed25519 Attestation, `git_state` (ไม่ Mutated/Truncated) และความถูกต้องของ Waiver (ไม่ถูก `arlog revoke`) หากไม่ครอบคลุมจะออก Advisory Risk Flag `MISSING_REQUIRED_SUITE_PROOF` (`MEDIUM`)
  * `arlog_get_state` (Branch Handoff, Task Handoff `512..=8,192 B`, และ JSON `TaskContextPacket`) แสดง `completion_gate.required_suite` แบบ Query-Time Projection จาก Config ท้องถิ่น (ไม่เก็บใน `SessionState`) เพื่อให้ Agent เห็นเงื่อนไขตั้งแต่วินาทีแรกของ Session

---

## 16\. การยกระดับ Verification Trust Hardening, Windows Parity & Integrity (`v2.3.0`–`v2.3.3` — Shipped)

`v2.3.0` (Slices 32–35), `v2.3.1` (Slice 36), `v2.3.2` (Slice 37), และ `v2.3.3` (Slices 38–39) ยังคงยึด **Zero New Crates** (ADR-001 / ADR-0009 / ADR-0010), `#![forbid(unsafe_code)]`, `panic = "unwind"`, Hexagonal Purity ใน `src/core/`, Offline-Only `arlog mcp`, และ BLAKE3 Backward Compatibility สำหรับ Ledger `v1.0–v2.3` แบบ 100%

### 16.1 Out-of-Workspace Tier-2 Policy Seal & Subprocess/Git-Probe Isolation (Slice 32)

ปิดช่องทางที่ Tier-1 Agent ซึ่งมีสิทธิ์เขียนไฟล์ใน Workspace แก้ไข `.arlog/config.json` เพื่อลดความเข้มงวดของ Allowlist/Suite และป้องกัน Subprocess/Git Hook ที่ไม่ปลอดภัย:

* **Tier-2 Policy Seal (`src/adapters/outbound/policy_seal.rs`, `arlog policy seal|status`):**
  * เก็บไฟล์ Seal (`0600`, Atomic Write, Reject Symlink) ไว้นอก Repository ที่ `$ARLOG_POLICY_DIR` หรือ `~/.config/arlog/policies/<workspace_hash>.json` โดย `workspace_hash = blake3("arlog-policy-workspace-v1\0" || canonical_workspace_root)` บรรจุ BLAKE3 Digest ของ `.arlog/config.json` (`<= 16 KiB`, `#[serde(deny_unknown_fields)]`)
  * `arlog init` และ `arlog allowlist add|remove` อัปเดต Seal อัตโนมัติ; การแก้ `.arlog/config.json` ด้วยมือต้องรัน `arlog policy seal`
  * หากตรวจพบ `Mismatch` หรือ `InvalidSeal` ทั้งตอนเปิดและตอน Reload กลาง Session: `WorkspaceRuntime` ไม่สลับไปใช้ Config ใหม่และ Fail Closed ทุก Tier-1 Write/Proof ด้วย `CONFIG_SEAL_MISMATCH` (CLI Exit `3`) โดยยังเปิดให้ Read-Only Tools และ `arlog_get_audit_digest` ทำงานพร้อมธง `CRITICAL` (`CONFIG_SEAL_MISMATCH`); Workspace เก่าที่ยังไม่เคย Seal ทำงานต่อได้พร้อมธง `MEDIUM` (`UNSEALED_CONFIG`)
* **Git-Probe Hardening & External `proof_sandbox`:**
  * ทุกการเรียก `git` ผ่าน `run_git_bounded*` เติม `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never` เพื่อตัด Code Execution จาก `.git/config`
  * เพิ่ม Opt-in `Config.proof_sandbox` (`program` ห้าม Shell Wrapper, `<= 16` Fixed Args `<= 256 B`) ที่ Fail Closed ทันทีเมื่อ Spawn พลาด (ไม่ถอยกลับไปรันแบบไม่ครอบ Sandbox) โดยยังคงคำนวณ `cmd_blake3` จาก `(program, args)` เดิม และเพิ่ม Direct-Child + Process-Group `SIGKILL` ใน `ProcessGroupGuard`

### 16.2 Proof Policy Hardening, Branch Blocking Gates & Fresh Env Fingerprints (Slice 33)

* **Write-Time Proof Guards (`src/core/domain/policy.rs`, `presets.rs`):**
  * Opt-in `Config.suite_only: bool` บล็อก `arlog_run_proof` แบบ Ad-Hoc ด้วย `ALLOWLIST_DENIED` บังคับใช้ `arlog_run_proof_suite`
  * `Config.denied_arg_patterns` (`<= 64` รูปแบบ, `<= 128 B`, รองรับทั้ง Exact Token และ Multi-Token Contiguous Window) โดย Presets บล็อกแฟล็ก 0-Test อัตโนมัติ (`Rust`: `--no-run`, `--list`; `Go`: `-run=^$`, `-run ^$`, `-list=.*`, `-list .*`; `Python`: `--collect-only`, `--co`; `Node`: `--listTests`, `--passWithNoTests`)
* **Branch-Wide Blocking Gate Freeze & Fresh `EnvFingerprint`:**
  * เมื่อมี Blocking Human Gate (`blocking: true`) ค้างอยู่บน Branch ใด ๆ จะระงับ `COMPLETED` ทุก Task บน Branch นั้น และห้าม Tier-1 `CANCELLED` Task ที่ติด Gate
  * `EnvironmentProvider::capture_environment_fresh()` Probe Toolchain ใหม่ทุกครั้งที่รัน Proof และตอนตรวจ `require_local_env_proof` ขณะที่การอ่านทั่วไปยังใช้ Cache
* **Heuristic Audit Flags (`arlog_get_audit_digest`):** `ZERO_TESTS_DETECTED`, `TEST_SUITE_MODIFIED`, และ `ABANDONED_FAILED_TASK` (`MEDIUM`)

### 16.3 Stale-Proof Digest Hardening, Lock-Held Capture & Post-Completion Drift (Slice 34)

* **Expanded `working_tree_digest` (`src/adapters/outbound/git/digest.rs`):**
  * Hash สถานะ Git Submodule (`<= 64` Submodules ภายใต้ `SUBMODULES\0`; เกินกำหนดตั้ง `digest_truncated = true`)
  * Dereference Symlink ภายใน `canonical_toplevel` แบบจำกัดความลึก (`<= 4` Hops) เพื่อ Hash ทั้ง Path และเนื้อหาเป้าหมาย; Symlink ชี้ออกนอก Workspace, Dangling หรือ Cyclic จะ Hash เฉพาะ Raw Link Target โดยไม่อ่านไฟล์นอก Repo และแจ้ง `EXTERNAL_SYMLINK_IN_TREE` (`MEDIUM`)
  * Opt-in `Config.extra_watched_paths` (`<= 64` Relative Paths `<= 256 B`, ห้าม `..`/Absolute, `<= 1 MiB`/ไฟล์, `<= 16 MiB` รวม, มี Absent Marker ชัดเจน) และ Opt-in `Config.require_git_binding: bool`
* **Lock-Held Capture & Drift Audit:** ย้ายการเก็บ `post_git_state` (หลังรัน Proof) และ Completion Freshness Snapshot เข้าไปใน Exclusive `.arlog/lock` Transaction (`CommandService`) เพื่อปิด Pre-Lock TOCTOU และเพิ่ม `POST_COMPLETION_DRIFT` (`MEDIUM`) เมื่อ Working Tree เปลี่ยนแปลงหลัง Task `COMPLETED` ล่าสุดโดยไม่มี Task `IN_PROGRESS` หรือ Clean Commit มารองรับ

### 16.4 Ledger Prompt-Injection Defense (Slice 35)

* **Invisible Spoof Stripping (`bounds.rs`, `projector/sanitize.rs`, `diagnostics/`):** กรอง Unicode Tag Characters (`U+E0000..=U+E007F`), Zero-Width (`U+200B..=U+200D`, `U+2060..=U+2064`, `U+00AD`, `U+180E`), BiDi Overrides, BOM และ ANSI/VT Escapes ในทุก Projected View และ Audit Summary โดยไม่แตะ Raw `events.jsonl`
* **Structural Untrusted-Data Framing:** ใส่ `data_trust: "UNTRUSTED_DATA_NOT_INSTRUCTIONS"` ใน YAML Handoff (รวมอยู่ในงบ `MAX_HANDOFF_BYTES` / `max_bytes`), `AuditDigest`, `ProofDetail`, MCP `arlog_get_recent_events`, แบนเนอร์ใน Markdown Report และกฎชัดเจนใน `skills/arlog-ops/SKILL.md` (`<= 5.5 KiB`) + MCP `initialize.instructions` (`<= 2 KiB`)

### 16.5 Remembered Default Sync Remote (`v2.3.1` — Slice 36)

แก้ปัญหาการต้องพิมพ์ `--relay <URL>` ซ้ำและการหลุด Fallback ไป Push ขึ้น Git `origin` โดยไม่ตั้งใจ:

* **Out-of-Workspace Remote Store (`src/adapters/outbound/sync_remote.rs`):** เก็บ `sync_remotes.json` + `sync_remotes.lock` (`0700`/`0600`, `O_NOFOLLOW | O_NONBLOCK`, `fs4` 5s Lock, Atomic Write, `<= 256` Workspaces, `<= 128 KiB`) ไว้ใน `$ARLOG_KEYSTORE_DIR` (`~/.config/arlog/keystore/`) — ห้ามเก็บ URL ของ Relay ไว้ใน `.arlog/` หรือไฟล์ใน Git เด็ดขาด
* **Pure Precedence Resolver (`src/core/domain/sync_remote.rs`):**
  * ลำดับความสำคัญคงที่: `CLI (--relay | --remote)` > `ARLOG_RELAY` > `WorkspaceDefault` (ผูกด้วย `blake3("arlog-sync-remote-workspace-v1\0" || canonical_root)`) > `GlobalDefault` > `LegacyGitOrigin` (ถูกบล็อกทันทีเมื่อเปิด `--disable-git-fallback`)
  * ไฟล์ Config เสีย, Permission ผิด, หรือ `ARLOG_RELAY` ไม่ถูกต้องจะ **Fail Closed ทันที** (`SyncRemoteConfigInvalid`) และไม่ Downgrade ไป Git `origin`
* **CLI & Safety Semantics:** `arlog sync remote set|show|clear` (`--global`, `--all-workspaces`, `--disable-git-fallback`, `--allow-git-fallback`), `-u` / `--set-default` บน `sync push|pull` (บันทึกหลังสำเร็จเท่านั้น และ Conflict กับ `--dry-run`), `sync watch` และ `machine enroll` สืบทอด Relay Default อัตโนมัติ ส่วน `machine revoke` ยังคงบังคับระบุ `--relay <URL>` อย่างชัดเจนเสมอ

### 16.6 Windows & Node Dogfood Hardening (`v2.3.2` — Slice 37)

ปิดช่องว่างจากการใช้งานจริงบน Windows 11 + Node.js/Vitest โดยคง `.arlog/config.json` ให้พกพาได้ข้าม OS:

* **Windows `.exe` → `.cmd` → `.bat` `PATH` Resolution:** สำหรับชื่อโปรแกรมเปล่าใน Allowlist จะสแกน `PATH` สูงสุด `256` รายการโดยข้าม CWD, Relative Paths, พาธใน Workspace และ Symlink ที่ชี้เข้า Workspace; ทุกการเรียก `.cmd`/`.bat` จะปฏิเสธ `cmd.exe` Metacharacters แบบ Fail-Closed ก่อน Spawn และบล็อก Shell Wrappers ทั้งก่อนและหลัง Resolve
* **Unified Windows User-State Root & Safe Env:** ลำดับพาธนอก Workspace เป็น `ARLOG_*_DIR` → `XDG_CONFIG_HOME` → `APPDATA` → `HOME` (ตรวจจับไฟล์ Legacy ใน `%HOME%\.config\arlog` หรือ `%USERPROFILE%\.config\arlog` แบบ Fail-Closed) พร้อมขยาย Windows Safe Env Baseline (`USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`) และฉีด `NO_COLOR=1` อัตโนมัติในโหมด `scrub`
* **Linear ANSI Stripping & Audit Noise Reduction:** ล้าง ANSI CSI/OSC/ESC แบบ `O(n)` ก่อนเก็บ `output_snippet` (คง Raw Bytes ใน `output_blake3`), เพิ่มตัวตรวจจับ Vitest `"no test files found"`, จำกัด `TEST_SUITE_MODIFIED` เฉพาะกรณี `removed > added` / ลบไฟล์เทสต์ล้วน / แก้ Runner Manifest, และไม่ใส่ Non-Blocking `INFORM` ลง `pending_gates`

### 16.7 Core/MCP Integrity, Seal/Lock Hardening & Multi-OS CI (`v2.3.3` — Slices 38–39)

* **Core & MCP Integrity (`Slice 38`):** ติดตาม `applied_config_digest: Option<[u8; 32]>` ใน `WorkspaceRuntime` (`None` บน Fallback) เพื่อให้ `arlog policy seal` มีผลทันทีโดยไม่ต้องรีสตาร์ต MCP; เพิ่ม `read_all_strict` และ `read_branch_for_audit_with_anomalies` เพื่อแจ้ง Unrecovered Torn Tail เป็น `CorruptLedger` บน `verify` และ `CRITICAL` `CHAIN_INTEGRITY_FAILED` บน `audit`; ปิด TOCTOU ของ `tail --follow` ด้วย `get_filtered_events_with_tip`; คง Pre-Task Non-Blocking Gates ระหว่าง `session new --carry-open`; และเพิ่ม `McpBranchState` (Read-Only Auto-Resync / Fail-Closed `SESSION_BRANCH_STALE` บน Blind Write หลัง Session Rollover)
* **Policy Seal, Locking & Secret-Free Passphrases (`Slice 39`):** เพิ่ม `O_NONBLOCK | O_NOFOLLOW` (แก้ `aarch64` `0x8000`), `dev`/`ino` Continuity, ตรวจ Unix `0600` บนไฟล์ Seal และ Non-`0o022` Non-Symlink (รวม Trailing-Slash) บนโฟลเดอร์ `policies`; ถือ `.arlog/lock` ตลอด `allowlist` Auto-Seal (ตรวจ Seal ซ้ำใต้ Lock และ Rollback `.arlog/config.json` เมื่อ Mandatory Seal ล้มเหลว), `init` Auto-Seal, `policy seal` (Exclusive), `policy status` และ `WorkspaceRuntime` Open/Reload (Shared); เพิ่ม Env Var (`ARLOG_WRAP_PASSPHRASE`, `ARLOG_LOCK_PASSPHRASE` พร้อมใส่ใน `HARD_DENY_ENV_KEYS`), `--*-file` (`<= 4 KiB`, `0600`/`0400` Non-Symlink บน Unix) และ `--*-stdin` พร้อมคง Argv เดิม; เพิ่ม Multi-OS CI (`ubuntu-24.04`, `windows-latest`, `macos-15`, MSRV `1.88.0`) และ MIT `LICENSE`

---

## 17\. Operator Ergonomics, Inspection Parity & Windows Distribution (`v2.4.0` — Shipped)

`v2.4.0` (Slices 40–43, สอดคล้อง ADR-0010 และ ADR-0004 Amended) เพิ่มความสามารถด้านการจัดการประวัติ Session, CLI Audit/Proof Drill-Down, Tier-2 Policy/Suite CLI, Cooperative Signal Handling และ Windows Release Packaging/Self-Update โดยคง Hexagonal Purity ใน `src/core/`, `#![forbid(unsafe_code)]`, Zero Async Runtime, และ Offline-Only `arlog mcp`

### 17.1 Historical Session & Branch Lifecycle (`Slice 40`)

* **Read-Only Historical Inspection (`--session <ID>`):** รองรับการอ่านย้อนหลังทั้งใน `.arlog/sessions/<ID>` และ `.arlog/archive/<ID>` บนคำสั่ง Read-Only (`status`, `report`, `tail` ไม่มี `--follow`, `stats`, `audit` โหมด Ledger-Only, `show`, `proof-detail`, `verify`, `replay`, `branch list`) โดยปฏิเสธการเขียนและไลฟ์โพรบแบบ Fail-Closed
* **Session Management & Branch Parity:** เพิ่ม `arlog session list`, `arlog branch list [--json]` (ตรงกับ MCP `arlog_get_branch_state`), และ `arlog session archive` / `prune` ภายใต้ Exclusive Lock เพื่อจัดการขนาดพื้นที่และป้องกันการชนเพดาน `MAX_SYNC_SESSIONS` (`1,024`)

### 17.2 CLI Audit, Proof Drill-Down & MCP `EventFilter` Parity (`Slice 41`)

* **CLI Audit (`arlog audit`):** เปิดใช้ 33-Rule Audit Engine ผ่าน CLI (`--format text|json`, `--json`, `--fail-on <critical|high|medium|low>`, CI Exit Codes `0/1/2/3`, ติดตาม Pre-Truncation Severity และโหมด Ledger-Only เมื่อใช้ `--session <ID>`)
* **Event & Proof Inspection (`arlog show <SEQ>`, `arlog proof-detail <SEQ>`):** ตรวจดูเหตุการณ์เดี่ยวและผล Proof แบบแบ่งช่วง UTF-8 (`--offset`, `--max-bytes`, `--raw`), Provenance, Truncation Diagnostics และ `env_passed_keys` พร้อม Sanitize ข้อความบน Terminal
* **MCP `arlog_get_recent_events`:** เพิ่ม `EventFilter` (`types`, `task`, `actor`, `stage`) และ `scanned_tip_seq` จาก Snapshot เดียว

### 17.3 Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups (`Slice 42`)

* **Tier-2 `arlog suite` & `arlog policy`:** จัดการ Named Suites (`list|show|add|remove`) และ Workspace Policy (`show|set|env|denied-args|watched-paths`) ภายใต้ Exclusive `.arlog/lock` + Pre-Parse Seal Check + Atomic Rollback + Auto-Seal
* **8 Stack Presets & Signal Handling:** ขยาย `arlog init --preset` เป็น 8 Presets (`rust`, `node`, `pnpm`, `yarn`, `bun`, `go`, `python`, `python-uv`) และเพิ่ม Cooperative `SIGINT`/`SIGTERM` (Unix) / `Ctrl-C`/`Ctrl-Break` (Windows) ผ่าน `ctrlc` ใน `serve run`, `sync watch` และ `tail --follow` เพื่อคง Connection Drain และ `Zeroizing` Drop Guards
* **Dogfood Follow-Ups:** เพิ่ม `digest_truncated` Reason/Path Diagnostics, Opt-In Clean-Tree `allow_cross_task_proof_reuse`, และ Tier-2 `--waive-proof --waiver-kind non-code` (ตรวจจับ Code-Diff Smuggling ผ่าน `NON_CODE_WAIVER_CODE_DIFF`)

### 17.4 Windows Release Packaging & Cross-Platform `arlog update` (`Slice 43`)

* **Windows Distribution:** เพิ่ม `x86_64-pc-windows-msvc` `.zip` (`arlog.exe`, `README.md`, `LICENSE`) และ LF Checksum Artifacts ใน `.github/workflows/release.yml` พร้อมสคริปต์ติดตั้ง Non-Admin `install.ps1` (`%LOCALAPPDATA%\arlog\bin`, TLS 1.2+, `Get-FileHash`, Bounded `ZipFile` Extraction, Opt-In `-AddToPath`)
* **Cross-Platform `arlog update` (ADR-0004 Amended):** ใช้ Streaming In-Process `sha2` SHA-256 ข้ามทุก OS, System32-Pinned `curl.exe`/`tar.exe` บน Windows, และการสลับไฟล์แบบ Synchronous Rename-Aside (`arlog.exe` -> `arlog.exe.old`) พร้อม Automatic Rollback และ Cleanup รอบถัดไป

---

## 18\. Incremental Scaling, Cross-Platform Portability & Modularity (`v2.5.0` — Shipped)

`v2.5.0` (Slices 44–45) ยกระดับประสิทธิภาพการอ่าน/เขียน Ledger เป็นระดับ Incremental, รวมศูนย์ OS Adapter เพื่อความเข้ากันได้ข้ามแพลตฟอร์ม และแยกโมดูลขนาดใหญ่โดยไม่เปลี่ยนแปลง CLI/MCP/BLAKE3/`ARLOGBN2` Wire Compatibility

### 18.1 Incremental Filestore & Single-Pass Verification (`Slice 44`)

* **Verified Tip Checkpointing (`TipCheckpoint`):** เก็บ `(segment_index, byte_offset, tip_seq, tip_hash)` ใน `state.json` ทำให้ Routine Appends (`with_write_tx`) และ `load_state` ตรวจสอบเฉพาะ Delta Tail Bytes พร้อม `O(1)` Newline Boundary Check และ Fallback ไป Full Scan อัตโนมัติเมื่อพบความผิดปกติ (ลดความซับซ้อนจาก `O(N^2)` เป็น `O(delta)`)
* **Zero-Copy Single-Pass Verification & Backward Scanning:** ลดการโคลน `Event` ซ้ำ `2x` ใน `read_full_chain`; รวม `verify_chain` + `verify_attestations` เป็น Single-Lock Single-Pass (`QueryPort::verify_branch_full` + `read_strict_chain_for_verification`); เพิ่ม `filestore/backward.rs` สำหรับ `read_recent`, `read_event`, `show`, `proof-detail` และ Empty-Filter `tail --follow`; อ่าน Markdown Report ใต้ Lock เดียว, ข้าม Ancestor Full-Chain Load ใน `session new` เมื่อไม่มี `--carry-open`, และลดการ Parse Config ซ้ำด้วยการเทียบ Raw Bytes

### 18.2 Cross-Platform Portability, Unified Process Guard & Modularity (`Slice 45`)

* **Portable Secure-File Adapter (`src/adapters/outbound/secure_fs.rs`):** รวมศูนย์จุดเปิดไฟล์/ล็อกไฟล์ที่เคย Hardcode `O_NONBLOCK`/`O_NOFOLLOW`/`ELOOP` ทั้งหมดมาใช้ `rustix::fs` (`OFlags::NOFOLLOW | NONBLOCK`, รองรับ `ELOOP`/`EMLINK`/`EFTYPE` บน Linux/macOS/BSD, Fail-Closed Rejection บน Perm-Tampered Lock Files, และ Zero-Reallocation `Zeroizing` Chunk Read Loop)
* **Unified Subprocess & Windows Job-Object Guard (`src/adapters/outbound/process_guard.rs`):** รวม RAII Process-Group Guard ทั้ง 3 จุด (`verifier/process.rs`, `git/process.rs`, `env.rs`) เป็น `ManagedProcessGuard` เดียว พร้อม Windows Job Object (`win32job`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) สำหรับตัด Process Tree ทั้งหมดเมื่อ Timeout/Flood/Drop และ Fallback ไปยัง System32-Pinned `%SystemRoot%\System32\taskkill.exe` บนโฮสต์ที่จำกัด Nested Job
* **Reconciled Ports & Module Decomposition:** ปรับ `CommandPort` และ `QueryPort` (`src/core/ports/inbound.rs`) ให้สอดคล้องกับการใช้งานจริงทั้งหมด, ยุบ Telescoping Signatures เป็น `CommandPorts`/`CommandServiceConfig`/`ActorContext`/`AuditContext`, และแยก `command/`, `diagnostics/audit/`, `relay/watch/`, `crypto/keystore/` เป็น Sub-Modules ที่ชัดเจน

