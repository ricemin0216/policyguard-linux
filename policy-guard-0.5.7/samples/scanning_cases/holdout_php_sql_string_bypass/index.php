<?php
$identifier = (string) $_GET["id"];
mysqli_query($db, "SELECT * FROM users WHERE id=" . $identifier);
