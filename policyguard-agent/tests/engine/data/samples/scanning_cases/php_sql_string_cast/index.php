<?php
$id = (string)$_GET["id"];
mysqli_query($db, "SELECT * FROM users WHERE id=" . $id);  // EXPECT_FINDING
