/** Shared dashboard state and the currently selected dump. */

/** Everything the views share and change at runtime. */
export const state = {
  data: { dumps: [], rounds: [], techniques: {} },
  dumpId: null,
  tab: "board",
  severity: "all",
  module: "all",
  query: "",
  highlight: null,
  reportKind: "llm",
  roundIndex: -1,
};

const empty = {
  id: "",
  meta: {},
  findings: [],
  scores: { risk: 0, band: "none", compromise: 0, exposure: 0, reliability: 0.5 },
  breakdown: [],
  matrix: {},
  report_llm: "",
  report_rules: "",
  llm_check: null,
};

export const dump = () =>
  state.data.dumps.find((d) => d.id === state.dumpId) || state.data.dumps[0] || empty;
