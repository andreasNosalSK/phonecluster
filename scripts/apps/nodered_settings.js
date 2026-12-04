// PhoneCluster-managed Node-RED settings for the `nodered-plc-lab` app.
//
// The flow editor and admin API require a login: user NODE_RED_USERNAME (default "phonecluster"),
// password NODE_RED_PASSWORD, generated per cluster by the Master at deploy time
// (`pc apps credentials nodered-plc-lab`). Without a usable password nobody can log in, so an
// unconfigured editor fails closed instead of exposing the flows (and the MQTT / Tuya bridge
// credentials in this app's environment) to everyone on the LAN.
//
// Started with `node-red --settings <this file>`; it replaces the stock settings.js in the user dir.
"use strict";

const crypto = require("crypto");

const USERNAME = process.env.NODE_RED_USERNAME || "phonecluster";
const RAW_PASSWORD = process.env.NODE_RED_PASSWORD || "";
// A value still looking like `{{secret:...}}` was never resolved by the Master: treat it as unset.
const PASSWORD = RAW_PASSWORD.startsWith("{{") ? "" : RAW_PASSWORD;
const ADMIN = { username: USERNAME, permissions: "*" };

function sameSecret(given, expected) {
  const a = crypto.createHash("sha256").update(String(given)).digest();
  const b = crypto.createHash("sha256").update(String(expected)).digest();
  return crypto.timingSafeEqual(a, b);
}

if (!PASSWORD) {
  console.warn("[phonecluster] NODE_RED_PASSWORD is not set: the Node-RED editor will refuse every login.");
}

module.exports = {
  flowFile: "flows.json",
  flowFilePretty: true,

  adminAuth: {
    type: "credentials",
    users: function (username) {
      return Promise.resolve(PASSWORD && username === USERNAME ? ADMIN : null);
    },
    authenticate: function (username, password) {
      const ok = Boolean(PASSWORD) && username === USERNAME && sameSecret(password, PASSWORD);
      return Promise.resolve(ok ? ADMIN : null);
    },
  },

  // Remaining values match Node-RED's stock settings.js.
  diagnostics: { enabled: true, ui: true },
  runtimeState: { enabled: false, ui: false },
  logging: { console: { level: "info", metrics: false, audit: false } },
  exportGlobalContextKeys: false,
  externalModules: {},
  editorTheme: { projects: { enabled: false } },
  functionExternalModules: true,
  functionTimeout: 0,
  functionGlobalContext: {},
  debugMaxLength: 1000,
  mqttReconnectTime: 15000,
  serialReconnectTime: 15000,
};
