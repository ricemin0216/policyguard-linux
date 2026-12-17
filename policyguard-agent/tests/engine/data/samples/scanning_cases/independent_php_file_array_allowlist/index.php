<?php
$name = $_GET["file"];
if (!in_array($name, ["public.txt", "guide.txt"], true)) { exit; }
readfile("/srv/public/" . $name);
