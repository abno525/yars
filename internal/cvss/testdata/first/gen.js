// Prints what the Go code and its tests have from FIRST's CVSS 4.0 calculator,
// the files beside this one (SOURCE). Run it in this folder:
//
//	node gen.js table > ../../table40.go
//	node gen.js scores > scores.txt
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");

// The files set globals and declare functions: in one context each sees the
// others', as in FIRST's page.
const first = vm.createContext({});
for (const name of ["metrics.js", "cvss_lookup.js", "max_composed.js", "max_severity.js", "cvss_score.js"]) {
	vm.runInContext(fs.readFileSync(path.join(__dirname, name), "utf8"), first, { filename: name });
}

// table is table40.go. The keys are sorted, which is the order of
// cvss_lookup.js: an object lists keys that look like numbers first.
function table() {
	const lookup = first.cvssLookup_global;
	let out = "package cvss\n\n" +
		"// table40 is the score of each MacroVector: cvss_lookup.js of FIRST's\n" +
		"// calculator, as testdata/first/gen.js prints it. Not to be edited by hand.\n" +
		"var table40 = map[string]float64{\n";
	for (const key of Object.keys(lookup).sort()) {
		out += "\t\"" + key + "\": " + lookup[key] + ",\n";
	}
	return out + "}\n";
}

// score is the calculator's score of the base metrics picked. All others are
// Not Defined (X), as on its page.
function score(picked) {
	const selected = {};
	for (const [key, values] of Object.entries(first.expectedMetricOrder)) {
		selected[key] = key in picked ? picked[key] : "X";
		if (!values.includes(selected[key])) {
			throw new Error(key + ":" + selected[key] + " is no value of metrics.js");
		}
	}
	return first.cvss_score(selected, first.cvssLookup_global, first.maxSeverity, first.macroVector(selected));
}

// scores is scores.txt: a line for each choice of the five exploitability
// metrics, with the 729 scores over VC, VI, VA, SC, SI and SA behind it, VC
// outermost and each None, Low, High. A score is two hex digits: ten times it.
function scores() {
	const impact = ["N", "L", "H"];
	let out = "";
	for (const AV of ["N", "A", "L", "P"])
	for (const AC of ["L", "H"])
	for (const AT of ["N", "P"])
	for (const PR of ["N", "L", "H"])
	for (const UI of ["N", "P", "A"]) {
		out += `AV:${AV}/AC:${AC}/AT:${AT}/PR:${PR}/UI:${UI} `;
		for (const VC of impact)
		for (const VI of impact)
		for (const VA of impact)
		for (const SC of impact)
		for (const SI of impact)
		for (const SA of impact) {
			const s = score({ AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA });
			out += Math.round(s * 10).toString(16).padStart(2, "0");
		}
		out += "\n";
	}
	return out;
}

const print = { table, scores }[process.argv[2]];
if (!print) {
	console.error("usage: node gen.js table|scores");
	process.exit(2);
}
process.stdout.write(print());
