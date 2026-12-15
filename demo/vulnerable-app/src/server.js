// Serveur Express volontairement vulnérable — démonstration SecForge
const express = require("express");
const _ = require("lodash");
const app = express();

app.get("/calc", (req, res) => {
  // CWE-95 : injection de code via eval
  res.send(String(eval(req.query.expr)));
});

app.get("/hello", (req, res) => {
  // CWE-79 : XSS réfléchi
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.post("/merge", express.json(), (req, res) => {
  res.json(_.merge({}, req.body));
});

app.listen(3000);
