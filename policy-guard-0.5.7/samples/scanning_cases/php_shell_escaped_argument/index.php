<?php
$value = $_GET["text"];
exec("printf %s " . escapeshellarg($value));
