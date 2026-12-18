<?php
$endpoint = $_GET["endpoint"];
$handle = curl_init($endpoint); // EXPECT_FINDING
curl_exec($handle);
