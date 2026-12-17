<?php
$value = $_GET["text"];
system("printf %s " . escapeshellarg($value));
