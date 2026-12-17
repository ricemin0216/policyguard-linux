<?php
$untrusted = $_COOKIE["filter"];
$db->query("SELECT * FROM users LIMIT 10");
