'use strict';

const { runDemo } = require('../services/demoService');

function demo(req, res) {
    const name = String(req.query.name || 'World');
    res.json(runDemo(name));
}

module.exports = { demo };