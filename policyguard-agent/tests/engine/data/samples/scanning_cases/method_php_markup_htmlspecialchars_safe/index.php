<?php
$value = htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8");
print "<p>" . $value . "</p>";
