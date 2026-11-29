// language: C++17, header, target: Windows 11 x64
// *seed signature library for Roblox engine landmarks*
// *patterns are starting points — real builds drift; keep this list in sync with your current Roblox version*
#pragma once
#include "scan.hpp"

namespace rbx::sigs {

// each signature below targets a known Roblox-engine landmark. Comments explain the anchor.
// 0xCC is wildcard.
//
// IMPORTANT: Hyperion lazily decrypts pages. Run the scanner only AFTER the game you're in has been
// playing for 15-30 seconds so the hot paths are decrypted in memory. Cold regions will return
// ciphertext and won't match.

inline std::vector<scan::Sig> library() {
    std::vector<scan::Sig> s;

    // RBX::ScriptContext::resume — one of the most anchorable, references "LocalPlayer" or
    // "ScriptContext" literal strings and has a stable prologue. This is a loose placeholder;
    // confirm against your build with the scanner and update.
    s.push_back({
        "scriptcontext_resume",
        "RBX::ScriptContext::resume (coroutine resume entry)",
        // prologue: push rbp ; mov rbp, rsp ; push r15 ; push r14 ; push rbx ; sub rsp, ??
        { 0x40, 0x55, 0x48, 0x8D, 0xAC, 0x24, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x81, 0xEC },
        -1, 0
    });

    // RBX::TaskScheduler::stepJobs — called every frame. Anchor: refs the string "performStep"
    // or "stepJobs" in a nearby block. First-pass sig matches the common prologue shape.
    s.push_back({
        "task_scheduler_step",
        "RBX::TaskScheduler::stepJobs (per-frame scheduler tick)",
        // push rbx ; push rsi ; push rdi ; push r14 ; push r15 ; sub rsp, ??
        { 0x40, 0x53, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC },
        -1, 0
    });

    // RBX::DataModel::open — called on DataModel init; refs "DataModel" literal and the
    // service bootstrap table nearby.
    s.push_back({
        "datamodel_open",
        "RBX::DataModel::open",
        // generic 7-reg prologue — tighten after locating the "DataModel" string xref manually
        { 0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0xCC, 0x49, 0x89, 0x73 },
        -1, 0
    });

    // FakeDataModel pointer — a global pointer that's LEA'd from a well-known caller.
    // The conventional hunt: find a function that pushes rbx and loads the pointer via rip-rel LEA.
    s.push_back({
        "fake_datamodel_ptr",
        "FakeDataModel global pointer (rip-relative LEA site)",
        // lea rcx, [rip + disp32]   (seven-byte form with wildcarded reg bits in modrm)
        { 0x48, 0x8D, 0x0D, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x8B, 0x01, 0x48, 0x8B, 0x80 },
        3, -1  // resolve rip-rel disp32 at offset 3
    });

    // Print function — a Lua-exposed print wrapper, great canary that resolves once Lua is up.
    s.push_back({
        "rbx_print",
        "RBX::ScriptContext::print (Lua-exposed print)",
        // specific to Luau C function prologue returning int from (lua_State*):
        // sub rsp, 28 ; mov rcx, [rcx+??] ; ... — placeholder, refine from your build
        { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x49, 0xCC, 0x48, 0x8B, 0x01 },
        -1, 0
    });

    // RBX::Instance::getClassName — virtual, but its implementation stub is anchorable.
    s.push_back({
        "instance_getclassname",
        "RBX::Instance::getClassName impl",
        // mov rax, [rcx] ; jmp [rax + ??]   — thunk pattern  (placeholder; rebuild per build)
        { 0x48, 0x8B, 0x01, 0x48, 0xFF, 0x60, 0xCC },
        -1, 0
    });

    // LuaD_pcall / lua_pcall location — searchable by the error-handler constant.
    s.push_back({
        "lua_pcall",
        "Luau D_pcall (pcall core)",
        // cmp eax, 0 ; jne ... ; mov rbx, rsi ; mov [rdi+??], rbx
        { 0x83, 0xF8, 0x00, 0x74, 0xCC, 0x48, 0x89, 0xF3, 0x48, 0x89, 0x5F },
        -1, 0
    });

    // luaO_nilobject — a stable data pointer (the shared nil TValue). Found in .rdata.
    s.push_back({
        "luaO_nilobject_ref",
        "luaO_nilobject reference (rip-rel load into rcx)",
        // 48 8D 0D ?? ?? ?? ?? 48 8B 01 83 38 00  — lea rcx, [nilobj]; mov rax,[rcx]; cmp [rax],0
        { 0x48, 0x8D, 0x0D, 0xCC, 0xCC, 0xCC, 0xCC, 0x48, 0x8B, 0x01, 0x83, 0x38, 0x00 },
        3, -1
    });

    return s;
}

} // namespace rbx::sigs
