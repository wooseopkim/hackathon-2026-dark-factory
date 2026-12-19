"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

class Element {
  constructor() {
    this.children = [];
    this.events = {};
    this.dataset = {};
    this.value = "";
    this.hidden = true;
  }

  insertCell() {
    const cell = new Element();
    this.append(cell);
    return cell;
  }

  append(child) {
    this.children.push(child);
  }

  replaceChildren(...children) {
    this.children = children;
  }

  addEventListener(event, handler) {
    this.events[event] = handler;
  }
}

const elements = new Map();
function element(id) {
  if (!elements.has(id)) elements.set(id, new Element());
  return elements.get(id);
}

const exposures = [
  {
    deployment_id: "d.1", advisory_id: "A:1", ecosystem: "heron", package: "libz",
    version: "2.0rc1", fix_by: 9, exploited: true, overdue: true,
  },
  {
    deployment_id: "d.2", advisory_id: "Z", ecosystem: "crane", package: "p",
    version: "2:1.0~rc1-1", fix_by: 15, exploited: false, overdue: true,
  },
];
const requests = [];
let summary = '{"day":9007199254740993,"open_exposures":2,"overdue":2,"exploited_open":1,"risk":240}';
const document = {
  getElementById: element,
  querySelector: (selector) => element(selector.split('"')[1]),
  createElement: () => new Element(),
};

async function fetch(url, options) {
  requests.push([url, options.headers.Authorization]);
  if (options.headers.Authorization !== "Bearer ops") return { status: 403 };
  if (url === "/summary") return { ok: true, text: async () => summary };
  const filters = new URL(url, "http://localhost").searchParams;
  assert.equal(filters.get("limit"), "50");
  const ecosystem = filters.get("ecosystem");
  return {
    ok: true,
    text: async () => JSON.stringify({
      exposures: exposures.filter((row) => !ecosystem || row.ecosystem === ecosystem),
      has_more: false,
    }),
  };
}

vm.runInNewContext(fs.readFileSync(path.join(__dirname, "dashboard.js"), "utf8"), {
  document, fetch, URLSearchParams,
});

const settled = () => new Promise((resolve) => setImmediate(resolve));
async function verify() {
  const button = element("credentials").events.submit;
  const token = element("dashboard-token");
  const filter = element("exposures-ecosystem");
  const table = element("exposures");
  assert.equal(element("fleet").hidden, true);
  token.value = "team";
  button({ preventDefault() {} });
  await settled();
  assert.equal(element("fleet").hidden, true);
  assert.match(element("dashboard-error").textContent, /ops token/);

  token.value = "ops";
  button({ preventDefault() {} });
  await settled();
  assert.equal(element("fleet").hidden, false);
  assert.equal(element("dashboard-error").hidden, true);
  assert.equal(element("summary-day").textContent, "9007199254740993");
  assert.deepEqual(table.children.map((row) => row.dataset.testid), [
    "exposure-d.1/A:1", "exposure-d.2/Z",
  ]);
  const cells = table.children[0].children;
  assert.equal(cells[2].textContent, "heron libz");
  assert.equal(cells[3].textContent, "2.0rc1");
  assert.equal(cells[4].textContent, "9");
  assert.equal(cells[5].children[0].textContent, "exploited");

  filter.value = "crane";
  filter.events.change();
  await settled();
  assert.deepEqual(table.children.map((row) => row.dataset.testid), ["exposure-d.2/Z"]);
  assert.equal(table.children[0].children[5].children[0].textContent, "overdue");
  summary = '{"day":9007199254740994,"open_exposures":2,"overdue":2,"exploited_open":1,"risk":250}';
  element("dashboard-refresh").events.click();
  await settled();
  assert.equal(element("summary-risk").textContent, "250");
  assert.deepEqual(requests.at(-1), ["/exposures?limit=50&ecosystem=crane", "Bearer ops"]);
  console.log("Dashboard opens, rejects team credentials, filters, and refreshes with exact numbers");
}

verify().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
