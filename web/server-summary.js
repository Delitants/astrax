// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

import { formatDuration } from "./ui-common.js?v=18";

const summaryInterval = 10_000;
const validNumber = value => Number.isFinite(value) && value >= 0;
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : "-";

function ramLabel(memory) {
  const used = memory?.used_bytes;
  const total = memory?.total_bytes;
  if (!validNumber(used) || !validNumber(total) || total === 0 || used > total) return "RAM unavailable";
  const gib = 1024 ** 3;
  const [unit, scale] = total >= gib ? ["GiB", gib] : ["MiB", 1024 ** 2];
  return `RAM ${(used / scale).toFixed(1)} / ${(total / scale).toFixed(1)} ${unit}`;
}

export function createServerSummary({ root, requestJSON }) {
  const nodes = Object.fromEntries(Array.from(root.querySelectorAll("dd[id]"), node => [node.id, node]));
  let session;
  let timer;

  function render(status) {
    const load = status?.resources?.load_1m;
    nodes.serverLoad.textContent = validNumber(load) ? `CPU load (1m) ${load.toFixed(2)}` : "CPU load unavailable";
    nodes.serverMemory.textContent = ramLabel(status?.resources?.memory);
    nodes.serverRunning.textContent = `${count(status?.running_streams)} running`;
    nodes.serverStreamCounts.textContent = `${count(status?.enabled_streams)} enabled / ${count(status?.total_streams)} total`;
    nodes.serverVersion.textContent = status?.version || "Unavailable";
    nodes.serverBuild.textContent = status?.build || "Build unavailable";
    nodes.serverUptime.textContent = validNumber(status?.uptime_seconds) ? formatDuration(status.uptime_seconds) : "Unavailable";
  }

  async function update(owner) {
    let status;
    try {
      status = await requestJSON("/api/v1/status", { signal: owner.signal, cache: "no-store" });
    } catch {
      // A failed read must not make old counters look current.
    }
    if (session !== owner) return;
    render(status);
    timer = setTimeout(() => { void update(owner); }, summaryInterval);
  }

  return {
    start() {
      if (session) return;
      session = new AbortController();
      void update(session);
    },
    stop() {
      const owner = session;
      session = undefined;
      clearTimeout(timer);
      owner?.abort();
      for (const node of Object.values(nodes)) node.textContent = "-";
    },
  };
}
