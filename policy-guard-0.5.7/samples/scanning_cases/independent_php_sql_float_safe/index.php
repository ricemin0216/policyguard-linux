<?php
$amount = floatval($_GET["amount"]);
$db->query("SELECT * FROM payments WHERE amount = " . $amount);
