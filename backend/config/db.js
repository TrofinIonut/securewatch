const { load } = require('../data/jsonStore');

const connectDB = async () => {
  load();
  console.log('JSON persistence active. File: securewatch-data.json');
};

module.exports = connectDB;