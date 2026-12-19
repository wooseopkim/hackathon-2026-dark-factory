"use strict";

const byTestId = (id) => document.querySelector(`[data-testid="${id}"]`);
const fleet = document.getElementById("fleet");
const status = document.getElementById("status");
const error = byTestId("dashboard-error");
const filters = byTestId("exposures-ecosystem");
const exposureRows = byTestId("exposures");
let activeToken = null;
let currentRequest = 0;

class CredentialError extends Error {}

async function read(path, token) {
  const response = await fetch(path, { headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 401 || response.status === 403) {
    throw new CredentialError("Enter a valid ops token to open the fleet.");
  }
  if (!response.ok) throw new Error("The fleet could not be loaded. Open the fleet again to retry.");
  // The API uses only integral numbers. Read their decimal text without
  // rounding large days or deadlines through JavaScript's Number type.
  const tokens = /"(?:[^"\\]|\\.)*"|-?\d+(?=\s*[,}\]])/gs;
  const text = (await response.text()).replace(tokens, (token) =>
    token.startsWith('"') ? token : `"${token}"`
  );
  return JSON.parse(text);
}

function textCell(row, value, testId) {
  const cell = row.insertCell();
  cell.textContent = value;
  if (testId) cell.dataset.testid = testId;
  return cell;
}

function exposureRow(item) {
  const row = document.createElement("tr");
  const id = `exposure-${item.deployment_id}/${item.advisory_id}`;
  const state = item.exploited ? "exploited" : (item.overdue ? "overdue" : "open");
  row.dataset.testid = id;
  textCell(row, item.deployment_id);
  textCell(row, item.advisory_id);
  textCell(row, `${item.ecosystem} ${item.package}`, `${id}-package`);
  textCell(row, item.version, `${id}-version`);
  textCell(row, item.fix_by, `${id}-due`);
  const marker = document.createElement("span");
  marker.className = state;
  marker.textContent = state;
  const stateCell = textCell(row, "", `${id}-state`);
  stateCell.append(marker);
  return row;
}

async function load(token, reopening = false) {
  const request = ++currentRequest;
  error.hidden = true;
  status.textContent = "Loading fleet…";
  status.hidden = false;
  if (reopening) fleet.hidden = true;
  const query = new URLSearchParams({ limit: "50" });
  if (filters.value) query.set("ecosystem", filters.value);
  let showStatus = false;
  try {
    const [summary, page] = await Promise.all([
      read("/summary", token), read(`/exposures?${query}`, token)
    ]);
    if (request !== currentRequest) return;
    for (const field of ["day", "open_exposures", "overdue", "exploited_open", "risk"]) {
      byTestId(`summary-${field.replaceAll("_", "-")}`).textContent = summary[field];
    }
    exposureRows.replaceChildren(...page.exposures.map(exposureRow));
    document.getElementById("empty").hidden = page.exposures.length !== 0;
    document.getElementById("more").hidden = !page.has_more;
    activeToken = token;
    fleet.hidden = false;
  } catch (failure) {
    if (request !== currentRequest) return;
    if (failure instanceof CredentialError) {
      activeToken = null;
      fleet.hidden = true;
      exposureRows.replaceChildren();
      error.textContent = failure.message;
      error.hidden = false;
    } else {
      status.textContent = "The fleet could not be loaded. Try again.";
      showStatus = true;
    }
  } finally {
    if (request === currentRequest) status.hidden = !showStatus;
  }
}

document.getElementById("credentials").addEventListener("submit", (event) => {
  event.preventDefault();
  load(byTestId("dashboard-token").value, true);
});
byTestId("dashboard-refresh").addEventListener("click", () => {
  if (activeToken !== null) load(activeToken);
});
filters.addEventListener("change", () => {
  if (activeToken !== null) load(activeToken);
});
