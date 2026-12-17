const axios = require("axios");
exports.fetch = async (req) => {
    return axios.request({method: "POST", url: req.body.url});
};
