// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

mod forwarder_tests;
mod generic_view;
mod projection_tests;
mod reply_tests;
mod settings_tests;

use busbar_plugin_sdk::typed::hook::View;
use busbar_plugin_sdk::typed::{Fail, Full};

use crate::projection::{self, Op};
use crate::reply::Say;

pub(crate) fn write(op: Op, bytes: &[u8]) -> Result<busbar_plugin_sdk::secure::SecureVec, Fail> {
    projection::write(op, View::new(bytes)).map(|envelope| envelope.body)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Said {
    pub verb: &'static str,
    pub order: Vec<u32>,
    pub tags: Vec<String>,
    pub status: Option<u16>,
    pub message: String,
    pub body: Vec<u8>,
    pub count: usize,
}

impl Say for Said {
    fn abstain(&mut self) -> Result<(), Full> {
        self.verb = "abstain";
        self.count += 1;
        Ok(())
    }
    fn prefer(&mut self, order: impl Iterator<Item = u32>) -> Result<(), Full> {
        self.verb = "prefer";
        self.order = order.collect();
        self.count += 1;
        Ok(())
    }
    fn prioritize(&mut self, set: impl Iterator<Item = u32>) -> Result<(), Full> {
        self.verb = "prioritize";
        self.order = set.collect();
        self.count += 1;
        Ok(())
    }
    fn restrict<'a>(&mut self, tags: impl Iterator<Item = &'a str>) -> Result<(), Full> {
        self.verb = "restrict";
        self.tags = tags.map(str::to_owned).collect();
        self.count += 1;
        Ok(())
    }
    fn reject(&mut self, status: Option<u16>, message: &str) -> Result<(), Full> {
        self.verb = "reject";
        self.status = status;
        self.message = message.to_owned();
        self.count += 1;
        Ok(())
    }
    fn rewrite(&mut self, body: &[u8]) -> Result<(), Full> {
        self.verb = "rewrite";
        self.body = body.to_vec();
        self.count += 1;
        Ok(())
    }
}

pub(crate) fn said_decision(decision: &crate::reply::Decision<'_>) -> Said {
    let mut said = Said::default();
    crate::reply::decision_answer(&mut said, decision).unwrap();
    assert_eq!(said.count, 1);
    said
}

pub(crate) fn said_rewrite(rewrite: &crate::reply::Rewrite<'_>) -> Said {
    let mut said = Said::default();
    crate::reply::rewrite_answer(&mut said, rewrite).unwrap();
    assert_eq!(said.count, 1);
    said
}
