'use strict';

const express = require('express');
const router = express.Router();

const { demo } = require('../controllers/demoController');
const { home } = require('../controllers/homeController');

router.get('/', home);
router.get('/api/demo', demo);

module.exports = router;