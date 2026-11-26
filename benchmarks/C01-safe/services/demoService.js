'use strict';

const lodash = require('lodash');

function runDemo(name) {
    const safeName = lodash.escape(name);

    return {
        message: `Hello, ${safeName}!`,
        selectedDependencyCalled: true,
        sink: 'patched lodash function'
    };
}

module.exports = { runDemo };