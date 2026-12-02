#ifndef OFFTUN_MINIHOOK_H
#define OFFTUN_MINIHOOK_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Lightweight, low-memory, thread-safe x86/x64 inline hook engine.
 * - Shares 4KB near-target trampoline slabs (128B/slot, RX protection after write),
 *   using ~4-8KB total per process instead of 64KB VA per hook.
 * - Suspends sibling threads & relocates RIP/EIP if inside patched prologue.
 */

#define MH_MAX_HOOKS    32
#define MH_SLAB_SIZE    4096
#define MH_SLOT_SIZE    128
#define MH_SLOTS_PER_SLAB (MH_SLAB_SIZE / MH_SLOT_SIZE)
#define MH_MAX_SLABS    8
#define MH_TRAMP_CAP    (MH_SLOT_SIZE - 32) /* 96 bytes */
#define MH_MAX_THREADS  256

typedef struct MhSlab {
    uint8_t* base;
    uint32_t used;
} MhSlab;

typedef struct MhHook {
    void*    target;
    void*    detour;
    void*    trampoline;
    void*    relay;
    uint8_t  orig_bytes[32];
    uint32_t stolen_len;
    int      enabled;
} MhHook;

static MhHook g_mh_hooks[MH_MAX_HOOKS];
static uint32_t g_mh_count = 0;
static MhSlab g_mh_slabs[MH_MAX_SLABS];
static uint32_t g_mh_slab_count = 0;

/* --- Minimal x86/x64 instruction decoder --- */

static int mh_has_modrm_1byte(uint8_t op) {
    if (op < 0x40) return (op & 7) < 4;
    if (op < 0x60) return 0;
    if (op == 0x62 || op == 0x63 || op == 0x69 || op == 0x6B) return 1;
    if (op >= 0x80 && op <= 0x8F) return 1;
    if (op == 0xC0 || op == 0xC1 || op == 0xC4 || op == 0xC5 || op == 0xC6 || op == 0xC7) return 1;
    if (op >= 0xD0 && op <= 0xD3) return 1;
    if (op >= 0xD8 && op <= 0xDF) return 1;
    if (op == 0xF6 || op == 0xF7 || op == 0xFE || op == 0xFF) return 1;
    return 0;
}

static int mh_imm_size_1byte(uint8_t op, int op66, int rex_w, uint8_t modrm_reg) {
    if (op < 0x40) {
        uint8_t col = op & 7;
        if (col == 4) return 1;
        if (col == 5) return op66 ? 2 : 4;
        return 0;
    }
    if (op == 0x68 || op == 0x69) return op66 ? 2 : 4;
    if (op == 0x6A || op == 0x6B) return 1;
    if (op >= 0x70 && op <= 0x7F) return 1;
    if (op == 0x80 || op == 0x82 || op == 0x83) return 1;
    if (op == 0x81) return op66 ? 2 : 4;
    if (op == 0x9A) return op66 ? 4 : 6;
    if (op >= 0xA0 && op <= 0xA3) return 0;
    if (op == 0xA8) return 1;
    if (op == 0xA9) return op66 ? 2 : 4;
    if (op >= 0xB0 && op <= 0xB7) return 1;
    if (op >= 0xB8 && op <= 0xBF) {
        if (rex_w) return 8;
        return op66 ? 2 : 4;
    }
    if (op == 0xC0 || op == 0xC1 || op == 0xC6) return 1;
    if (op == 0xC2 || op == 0xCA) return 2;
    if (op == 0xC7) return op66 ? 2 : 4;
    if (op == 0xC8) return 3;
    if (op == 0xCD) return 1;
    if (op >= 0xD4 && op <= 0xD5) return 1;
    if (op >= 0xE0 && op <= 0xE7) return 1;
    if (op == 0xE8 || op == 0xE9) return 4;
    if (op == 0xEA) return op66 ? 4 : 6;
    if (op == 0xEB) return 1;
    if (op == 0xF6 && (modrm_reg == 0 || modrm_reg == 1)) return 1;
    if (op == 0xF7 && (modrm_reg == 0 || modrm_reg == 1)) return op66 ? 2 : 4;
    return 0;
}

static int mh_has_modrm_2byte(uint8_t op2) {
    if (op2 <= 0x03 || op2 == 0x0D) return 1;
    if (op2 >= 0x10 && op2 <= 0x1F) return 1;
    if (op2 >= 0x20 && op2 <= 0x23) return 1;
    if (op2 >= 0x28 && op2 <= 0x2F) return 1;
    if (op2 >= 0x40 && op2 <= 0x76) return 1;
    if (op2 == 0x7E || op2 == 0x7F) return 1;
    if (op2 >= 0x90 && op2 <= 0x9F) return 1;
    if (op2 == 0xA3 || op2 == 0xA4 || op2 == 0xA5 || op2 == 0xAB ||
        op2 == 0xAC || op2 == 0xAD || op2 == 0xAE || op2 == 0xAF) return 1;
    if (op2 >= 0xB0 && op2 <= 0xC7) return 1; /* includes 0F B8 (popcnt) & 0F B9 (ud1) */
    if (op2 >= 0xD0 && op2 <= 0xFF) return 1;
    return 0;
}

static int mh_imm_size_2byte(uint8_t op2) {
    if (op2 >= 0x80 && op2 <= 0x8F) return 4;
    if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
        op2 == 0xA4 || op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 ||
        op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) return 1;
    return 0;
}

typedef struct MhDecodedInsn {
    int len;
    int is_rip_rel;
    int disp_offset;
    int disp_size;
    int is_rel_branch;
    int imm_offset;
    int imm_size;
    uint8_t opcode1;
    uint8_t opcode2;
} MhDecodedInsn;

static int mh_decode_insn(const uint8_t* p, MhDecodedInsn* out) {
    memset(out, 0, sizeof(*out));
    int i = 0;
    int op66 = 0;
    int addr67 = 0;
    int rex_w = 0;

    for (; i < 15; i++) {
        uint8_t b = p[i];
        if (b == 0x66) { op66 = 1; continue; }
        if (b == 0x67) { addr67 = 1; continue; }
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x36 || b == 0x3E || b == 0x26 ||
            b == 0x64 || b == 0x65) {
            continue;
        }
        break;
    }

#ifdef _WIN64
    if (p[i] >= 0x40 && p[i] <= 0x4F) {
        rex_w = (p[i] & 0x08) != 0;
        i++;
    }
#endif

    uint8_t op = p[i++];
    out->opcode1 = op;

    if (op >= 0xA0 && op <= 0xA3) {
#ifdef _WIN64
        int moffs = addr67 ? 4 : 8;
#else
        int moffs = addr67 ? 2 : 4;
#endif
        out->len = i + moffs;
        return out->len;
    }

    int has_modrm = 0;
    int imm_size = 0;
    int is_two_byte = 0;

    if (op == 0x0F) {
        is_two_byte = 1;
        uint8_t op2 = p[i++];
        out->opcode2 = op2;
        if (op2 == 0x38 || op2 == 0x3A) {
            i++;
            has_modrm = 1;
            if (op2 == 0x3A) imm_size = 1;
        } else {
            has_modrm = mh_has_modrm_2byte(op2);
            imm_size = mh_imm_size_2byte(op2);
            if (op2 >= 0x80 && op2 <= 0x8F) {
                out->is_rel_branch = 1;
            }
        }
    } else {
        has_modrm = mh_has_modrm_1byte(op);
        if (op == 0xE8 || op == 0xE9 || op == 0xEB || (op >= 0x70 && op <= 0x7F)) {
            out->is_rel_branch = 1;
        }
    }

    uint8_t modrm_reg = 0;
    if (has_modrm) {
        uint8_t modrm = p[i++];
        uint8_t mod = (modrm >> 6) & 3;
        modrm_reg = (modrm >> 3) & 7;
        uint8_t rm = modrm & 7;

        int has_sib = 0;
        uint8_t sib_base = 0;
        if (mod != 3 && rm == 4) {
            has_sib = 1;
            uint8_t sib = p[i++];
            sib_base = sib & 7;
        }

        if (mod == 0 && rm == 5) {
            out->disp_offset = i;
            out->disp_size = 4;
#ifdef _WIN64
            out->is_rip_rel = 1;
#endif
            i += 4;
        } else if (mod == 0 && has_sib && sib_base == 5) {
            out->disp_offset = i;
            out->disp_size = 4;
            i += 4;
        } else if (mod == 1) {
            out->disp_offset = i;
            out->disp_size = 1;
            i += 1;
        } else if (mod == 2) {
            out->disp_offset = i;
            out->disp_size = 4;
            i += 4;
        }
    }

    if (!is_two_byte) {
        imm_size = mh_imm_size_1byte(op, op66, rex_w, modrm_reg);
    }

    if (imm_size > 0) {
        out->imm_offset = i;
        out->imm_size = imm_size;
        i += imm_size;
    }

    out->len = i;
    return out->len;
}

static int mh_within_near_range(uintptr_t a, uintptr_t b) {
#ifdef _WIN64
    const uintptr_t limit = 0x70000000ULL;
    uintptr_t diff = (a >= b) ? (a - b) : (b - a);
    return diff <= limit;
#else
    (void)a; (void)b;
    return 1;
#endif
}

static void* mh_alloc_slab_near(void* target) {
#ifdef _WIN64
    uintptr_t base = (uintptr_t)target;
    const uintptr_t max_dist = 0x70000000ULL;
    uintptr_t min_addr = (base > max_dist) ? (base - max_dist) : 0x10000;
    uintptr_t max_addr = (base <= UINTPTR_MAX - max_dist) ? (base + max_dist) : UINTPTR_MAX;

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t gran = si.dwAllocationGranularity;

    for (int dir = 0; dir < 2; dir++) {
        uintptr_t addr = base & ~(gran - 1);
        while ((dir == 0 && addr >= min_addr) || (dir == 1 && addr <= max_addr)) {
            MEMORY_BASIC_INFORMATION mbi;
            if (VirtualQuery((void*)addr, &mbi, sizeof(mbi)) == 0) break;
            if (mbi.State == MEM_FREE && mbi.RegionSize >= MH_SLAB_SIZE) {
                uintptr_t reg_start = (uintptr_t)mbi.BaseAddress;
                uintptr_t reg_end = reg_start + mbi.RegionSize;
                uintptr_t cand;
                if (dir == 0) {
                    uintptr_t hi = (reg_end < max_addr) ? reg_end : max_addr;
                    cand = (hi >= MH_SLAB_SIZE) ? ((hi - MH_SLAB_SIZE) & ~(gran - 1)) : 0;
                } else {
                    uintptr_t lo = (reg_start > min_addr) ? reg_start : min_addr;
                    cand = (lo + gran - 1) & ~(gran - 1);
                }
                if (cand >= reg_start && cand + MH_SLAB_SIZE <= reg_end &&
                    mh_within_near_range(cand, base)) {
                    void* p = VirtualAlloc((void*)cand, MH_SLAB_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);
                    if (p) return p;
                }
            }
            if (dir == 0) {
                if ((uintptr_t)mbi.BaseAddress <= gran) break;
                addr = (uintptr_t)mbi.BaseAddress - gran;
            } else {
                uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
                if (next <= addr) break;
                addr = next;
            }
        }
    }
    return NULL;
#else
    (void)target;
    return VirtualAlloc(NULL, MH_SLAB_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ);
#endif
}

static uint8_t* mh_alloc_slot(void* target, MhSlab** out_slab) {
    for (uint32_t i = 0; i < g_mh_slab_count; i++) {
        MhSlab* s = &g_mh_slabs[i];
        if (s->used < MH_SLOTS_PER_SLAB) {
            uint8_t* cand = s->base + (size_t)s->used * MH_SLOT_SIZE;
            if (mh_within_near_range((uintptr_t)cand, (uintptr_t)target)) {
                s->used++;
                *out_slab = s;
                return cand;
            }
        }
    }
    if (g_mh_slab_count >= MH_MAX_SLABS) return NULL;
    uint8_t* page = (uint8_t*)mh_alloc_slab_near(target);
    if (!page) return NULL;
    MhSlab* s = &g_mh_slabs[g_mh_slab_count++];
    s->base = page;
    s->used = 1;
    *out_slab = s;
    return page;
}

static void mh_write_abs_jmp(uint8_t* dst_buf, const void* real_dst, void* to) {
#ifdef _WIN64
    (void)real_dst;
    dst_buf[0] = 0xFF;
    dst_buf[1] = 0x25;
    *(uint32_t*)(dst_buf + 2) = 0;
    *(uint64_t*)(dst_buf + 6) = (uint64_t)(uintptr_t)to;
#else
    dst_buf[0] = 0xE9;
    *(int32_t*)(dst_buf + 1) = (int32_t)((uintptr_t)to - ((uintptr_t)real_dst + 5));
#endif
}

/* Suspend all other threads in current process without allocating heap memory while suspended */
static uint32_t mh_suspend_siblings(HANDLE* out_handles, uint32_t max_handles) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    DWORD pid = GetCurrentProcessId();
    DWORD tid = GetCurrentThreadId();
    uint32_t count = 0;

    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.dwSize >= (DWORD)(offsetof(THREADENTRY32, th32OwnerProcessID) + sizeof(DWORD)) &&
                te.th32OwnerProcessID == pid && te.th32ThreadID != tid) {
                HANDLE hTh = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                                        FALSE, te.th32ThreadID);
                if (hTh) {
                    if (SuspendThread(hTh) != (DWORD)-1) {
                        out_handles[count++] = hTh;
                        if (count >= max_handles) break;
                    } else {
                        CloseHandle(hTh);
                    }
                }
            }
            te.dwSize = sizeof(te);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return count;
}

static void mh_relocate_thread_ips(
    HANDLE* threads, uint32_t count,
    uintptr_t src_base, uint32_t stolen,
    uintptr_t dst_base,
    const uint32_t* src_offs, const uint32_t* dst_offs, int n_insns)
{
    for (uint32_t i = 0; i < count; i++) {
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(threads[i], &ctx)) continue;
#ifdef _WIN64
        uintptr_t ip = (uintptr_t)ctx.Rip;
#else
        uintptr_t ip = (uintptr_t)ctx.Eip;
#endif
        if (ip >= src_base && ip < src_base + stolen) {
            uint32_t rel = (uint32_t)(ip - src_base);
            for (int k = 0; k < n_insns; k++) {
                if (src_offs[k] == rel) {
#ifdef _WIN64
                    ctx.Rip = (DWORD64)(dst_base + dst_offs[k]);
#else
                    ctx.Eip = (DWORD)(dst_base + dst_offs[k]);
#endif
                    SetThreadContext(threads[i], &ctx);
                    break;
                }
            }
        }
    }
}

static void mh_resume_siblings(HANDLE* handles, uint32_t count) {
    for (uint32_t i = 0; i < count; i++) {
        ResumeThread(handles[i]);
        CloseHandle(handles[i]);
    }
}

static int mh_create_and_enable(void* target, void* detour, void** original_out) {
    if (!target || !detour || !original_out) return 0;
    if (g_mh_count >= MH_MAX_HOOKS) return 0;

    const uint8_t* src = (const uint8_t*)target;
    uint32_t stolen = 0;
    MhDecodedInsn insns[8];
    uint32_t src_offs[8];
    uint32_t dst_offs[8];
    int n_insns = 0;

    while (stolen < 5 && n_insns < 8) {
        src_offs[n_insns] = stolen;
        int len = mh_decode_insn(src + stolen, &insns[n_insns]);
        if (len <= 0 || stolen + (uint32_t)len > 28) return 0;
        stolen += (uint32_t)len;
        n_insns++;
    }
    if (stolen < 5) return 0;

    MhSlab* slab = NULL;
    uint8_t* slot = mh_alloc_slot(target, &slab);
    if (!slot) return 0;

    uint8_t* relay = slot;
    uint8_t* tramp = slot + 32;

    int64_t jmp_rel = (int64_t)(uintptr_t)relay - (int64_t)((uintptr_t)target + 5);
    if (jmp_rel < INT32_MIN || jmp_rel > INT32_MAX) {
        slab->used--;
        return 0;
    }

    /* Build relay + trampoline into temporary stack buffer first, then copy into RX slab */
    uint8_t local_slot[MH_SLOT_SIZE];
    memset(local_slot, 0xCC, sizeof(local_slot));
    mh_write_abs_jmp(local_slot, relay, detour);

    uint32_t tramp_pos = 0;
    uint32_t src_pos = 0;
#ifdef _WIN64
    const uint32_t abs_jmp_len = 14;
#else
    const uint32_t abs_jmp_len = 5;
#endif

    for (int k = 0; k < n_insns; k++) {
        MhDecodedInsn* d = &insns[k];
        const uint8_t* cur_src = src + src_pos;
        uint8_t* cur_dst_real = tramp + tramp_pos;
        uint8_t* cur_dst_buf = local_slot + 32 + tramp_pos;
        dst_offs[k] = tramp_pos;

        if (d->is_rel_branch) {
            int64_t rel = 0;
            if (d->imm_size == 1) rel = *(const int8_t*)(cur_src + d->imm_offset);
            else if (d->imm_size == 4) rel = *(const int32_t*)(cur_src + d->imm_offset);
            uintptr_t abs_target = (uintptr_t)cur_src + d->len + (intptr_t)rel;

            if (d->opcode1 == 0xE9 || d->opcode1 == 0xEB) {
                if (tramp_pos + abs_jmp_len + abs_jmp_len > MH_TRAMP_CAP) { slab->used--; return 0; }
                mh_write_abs_jmp(cur_dst_buf, cur_dst_real, (void*)abs_target);
                tramp_pos += abs_jmp_len;
            } else if (d->opcode1 == 0xE8) {
                if (tramp_pos + 5 + abs_jmp_len > MH_TRAMP_CAP) { slab->used--; return 0; }
                int64_t new_rel = (int64_t)abs_target - (int64_t)((uintptr_t)cur_dst_real + 5);
                if (new_rel < INT32_MIN || new_rel > INT32_MAX) { slab->used--; return 0; }
                cur_dst_buf[0] = 0xE8;
                *(int32_t*)(cur_dst_buf + 1) = (int32_t)new_rel;
                tramp_pos += 5;
            } else {
                uint32_t need = 2 + abs_jmp_len;
                if (tramp_pos + need + abs_jmp_len > MH_TRAMP_CAP) { slab->used--; return 0; }
                uint8_t cc = (d->opcode1 == 0x0F) ? (d->opcode2 & 0x0F) : (d->opcode1 & 0x0F);
                cur_dst_buf[0] = (uint8_t)(0x70 | (cc ^ 1));
                cur_dst_buf[1] = (uint8_t)abs_jmp_len;
                mh_write_abs_jmp(cur_dst_buf + 2, cur_dst_real + 2, (void*)abs_target);
                tramp_pos += need;
            }
        } else {
            if (tramp_pos + (uint32_t)d->len + abs_jmp_len > MH_TRAMP_CAP) { slab->used--; return 0; }
            memcpy(cur_dst_buf, cur_src, d->len);
#ifdef _WIN64
            if (d->is_rip_rel) {
                int32_t orig_disp = *(const int32_t*)(cur_src + d->disp_offset);
                uintptr_t abs_data = (uintptr_t)cur_src + d->len + (intptr_t)orig_disp;
                int64_t new_disp = (int64_t)abs_data - (int64_t)((uintptr_t)cur_dst_real + d->len);
                if (new_disp < INT32_MIN || new_disp > INT32_MAX) { slab->used--; return 0; }
                *(int32_t*)(cur_dst_buf + d->disp_offset) = (int32_t)new_disp;
            }
#endif
            tramp_pos += (uint32_t)d->len;
        }
        src_pos += (uint32_t)d->len;
    }

    mh_write_abs_jmp(local_slot + 32 + tramp_pos, tramp + tramp_pos, (void*)(src + stolen));

    /* Write slot to slab and immediately restore PAGE_EXECUTE_READ (no persistent RWX) */
    DWORD slab_old = 0;
    if (!VirtualProtect(slab->base, MH_SLAB_SIZE, PAGE_EXECUTE_READWRITE, &slab_old)) {
        slab->used--;
        return 0;
    }
    memcpy(slot, local_slot, MH_SLOT_SIZE);
    VirtualProtect(slab->base, MH_SLAB_SIZE, PAGE_EXECUTE_READ, &slab_old);
    FlushInstructionCache(GetCurrentProcess(), slot, MH_SLOT_SIZE);

    /* Publish trampoline BEFORE patching target so detours see valid original_out immediately */
    *original_out = tramp;
    MemoryBarrier();

    /* Suspend sibling threads and atomically patch target prologue */
    HANDLE suspended[MH_MAX_THREADS];
    uint32_t n_susp = mh_suspend_siblings(suspended, MH_MAX_THREADS);

    DWORD old_prot = 0;
    int patched = 0;
    if (VirtualProtect(target, stolen, PAGE_EXECUTE_READWRITE, &old_prot)) {
        MhHook* h = &g_mh_hooks[g_mh_count];
        h->target = target;
        h->detour = detour;
        h->trampoline = tramp;
        h->relay = relay;
        h->stolen_len = stolen;
        memcpy(h->orig_bytes, src, stolen);

        uint8_t* dst = (uint8_t*)target;
        dst[0] = 0xE9;
        *(int32_t*)(dst + 1) = (int32_t)jmp_rel;
        for (uint32_t k = 5; k < stolen; k++) {
            dst[k] = 0x90;
        }

        VirtualProtect(target, stolen, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), target, stolen);

        if (n_susp > 0) {
            mh_relocate_thread_ips(suspended, n_susp, (uintptr_t)target, stolen,
                                   (uintptr_t)tramp, src_offs, dst_offs, n_insns);
        }

        h->enabled = 1;
        g_mh_count++;
        patched = 1;
    }

    if (n_susp > 0) {
        mh_resume_siblings(suspended, n_susp);
    }

    if (!patched) {
        *original_out = NULL;
        slab->used--;
        return 0;
    }
    return 1;
}

static void mh_unhook_all(void) {
    if (g_mh_count == 0) return;
    HANDLE suspended[MH_MAX_THREADS];
    uint32_t n_susp = mh_suspend_siblings(suspended, MH_MAX_THREADS);

    for (uint32_t i = 0; i < g_mh_count; i++) {
        MhHook* h = &g_mh_hooks[i];
        if (!h->enabled) continue;
        DWORD old_prot = 0;
        if (VirtualProtect(h->target, h->stolen_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            memcpy(h->target, h->orig_bytes, h->stolen_len);
            VirtualProtect(h->target, h->stolen_len, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), h->target, h->stolen_len);
        }
        h->enabled = 0;
    }

    if (n_susp > 0) {
        mh_resume_siblings(suspended, n_susp);
    }
}

#endif /* OFFTUN_MINIHOOK_H */
