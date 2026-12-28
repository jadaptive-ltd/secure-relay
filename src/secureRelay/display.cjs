// SPDX-License-Identifier: GPL-3.0-only
// Display hints are optional. They must account for every character of the fallback.
const types = new Set(["text","strong","fingerprint","command","warning-alert","error-alert","info-alert"]);
function checkedDisplay(display, fallback) {
  if (!Array.isArray(display) || !display.length || display.length > 24) return null;
  const rows = [];
  for (const row of display) {
    if (!row || !types.has(row.type) || typeof row.text !== "string" || !row.text.length) return null;
    const {type, text, label} = row;
    if (label !== undefined && (typeof label !== "string" || !label.trim() || label.length > 80 ||
        /[\p{Cc}\p{Cf}]/u.test(label))) return null;
    rows.push(label === undefined ? {type,text} : {type,label,text});
  }
  return rows.map(r => (r.label ? r.label+": " : "")+r.text).join("\n") === fallback ? rows : null;
}
module.exports = {checkedDisplay};
