// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! usage: pqz-measure-count <in.wasm> <out.wasm>   (also writes <out.wasm>.names: `c<index>\t<function name>` lines)
//! Global `acct` counts the operators Wasmer's metering (CosmWasm) charges 14x: loop, end, if, else, br, br_if,
//! br_table, call, call_indirect, return.
//!
//! Counting rule: every operator of the input counts 1 when it executes (structural ones included: block, loop, if,
//! else, end). A straight-line segment ends after block, loop, if, else, end, br, br_if, br_table, return or
//! unreachable; its first instruction is preceded by `c += <operators in the segment>`. Exact for a run without
//! traps (a segment left by a trap or by a branch out of a callee does not exist in wasm), and the added code is not
//! counted. memory.copy / memory.fill count 1 each (wasm32v1-none has neither).
use std::collections::HashMap;
use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{ConstExpr, ExportKind, GlobalType, Instruction as I, ValType};
use wasmparser::{Operator as O, Parser, Payload};

struct Counter {
    /// index of the first counter global (after the module's own globals)
    base: u32,
    /// defined functions seen so far
    nfunc: u32,
    ndefined: u32,
}

impl Reencode for Counter {
    type Error = std::convert::Infallible;

    fn parse_global_section(
        &mut self,
        g: &mut wasm_encoder::GlobalSection,
        s: wasmparser::GlobalSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_global_section(self, g, s)?;
        for _ in 0..=self.ndefined {
            let t = GlobalType {
                val_type: ValType::I64,
                mutable: true,
                shared: false,
            };
            g.global(t, &ConstExpr::i64_const(0));
        }
        Ok(())
    }

    fn parse_export_section(
        &mut self,
        e: &mut wasm_encoder::ExportSection,
        s: wasmparser::ExportSectionReader<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        reencode::utils::parse_export_section(self, e, s)?;
        for i in 0..self.ndefined {
            e.export(&format!("c{i}"), ExportKind::Global, self.base + i);
        }
        e.export("acct", ExportKind::Global, self.base + self.ndefined);
        Ok(())
    }

    fn parse_function_body(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        func: wasmparser::FunctionBody<'_>,
    ) -> Result<(), reencode::Error<Self::Error>> {
        let g = self.base + self.nfunc;
        self.nfunc += 1;
        let mut f = self.new_function_with_parsed_locals(&func)?;
        let mut r = func.get_operators_reader()?;
        let mut ops = Vec::new();
        while !r.eof() {
            ops.push(r.read()?);
        }
        let mut i = 0;
        while i < ops.len() {
            let mut j = i;
            while j < ops.len() && !ends_segment(&ops[j]) {
                j += 1;
            }
            let end = (j + 1).min(ops.len());
            let (a, n) = (
                self.base + self.ndefined,
                ops[i..end].iter().filter(|o| accounting(o)).count(),
            );
            for x in [
                I::GlobalGet(g),
                I::I64Const((end - i) as i64),
                I::I64Add,
                I::GlobalSet(g),
            ] {
                f.instruction(&x);
            }
            if n > 0 {
                for x in [
                    I::GlobalGet(a),
                    I::I64Const(n as i64),
                    I::I64Add,
                    I::GlobalSet(a),
                ] {
                    f.instruction(&x);
                }
            }
            for op in &ops[i..end] {
                f.instruction(&self.instruction(op.clone())?);
            }
            i = end;
        }
        code.function(&f);
        Ok(())
    }
}

fn ends_segment(op: &O) -> bool {
    matches!(
        op,
        O::Block { .. }
            | O::Loop { .. }
            | O::If { .. }
            | O::Else
            | O::End
            | O::Br { .. }
            | O::BrIf { .. }
            | O::BrTable { .. }
            | O::Return
            | O::Unreachable
    )
}

fn accounting(op: &O) -> bool {
    matches!(
        op,
        O::Loop { .. }
            | O::End
            | O::If { .. }
            | O::Else
            | O::Br { .. }
            | O::BrIf { .. }
            | O::BrTable { .. }
            | O::Call { .. }
            | O::CallIndirect { .. }
            | O::Return
    )
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let wasm = std::fs::read(&a[1]).unwrap();
    let (mut nglob, mut ndefined, mut names) = (0u32, 0u32, HashMap::new());
    for p in Parser::new(0).parse_all(&wasm) {
        match p.unwrap() {
            Payload::ImportSection(_) => panic!("a module with imports: not supported"),
            Payload::GlobalSection(s) => nglob = s.count(),
            Payload::FunctionSection(s) => ndefined = s.count(),
            Payload::CustomSection(c) => {
                if let wasmparser::KnownCustom::Name(r) = c.as_known() {
                    for n in r {
                        if let wasmparser::Name::Function(m) = n.unwrap() {
                            for x in m {
                                let x = x.unwrap();
                                names.insert(x.index, x.name.to_string());
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut c = Counter {
        base: nglob,
        nfunc: 0,
        ndefined,
    };
    let mut m = wasm_encoder::Module::new();
    c.parse_core_module(&mut m, Parser::new(0), &wasm).unwrap();
    std::fs::write(&a[2], m.finish()).unwrap();
    let t: String = (0..ndefined)
        .map(|i| {
            format!(
                "c{i}\t{}\n",
                names
                    .get(&i)
                    .map_or("?".into(), |s| format!("{:#}", rustc_demangle::demangle(s)))
            )
        })
        .collect();
    std::fs::write(format!("{}.names", a[2]), t).unwrap();
    println!(
        "{} functions instrumented, counters from global {nglob}",
        ndefined
    );
}
