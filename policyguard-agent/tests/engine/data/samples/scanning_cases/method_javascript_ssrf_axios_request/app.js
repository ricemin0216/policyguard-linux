const axios = require("axios");
exports.fetch = async (req) => {
    return axios.request({method: "GET", url: req.query.url});
};
