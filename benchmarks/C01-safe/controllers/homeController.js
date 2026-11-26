'use strict';

const caseInfo = require('../caseInfo');

function home(req, res) {
    res.json(caseInfo);
}

module.exports = { home };