const axios = require("axios");
function fetchTarget(req, res) {
    return axios.post(req.body.url, {probe: true});
}
