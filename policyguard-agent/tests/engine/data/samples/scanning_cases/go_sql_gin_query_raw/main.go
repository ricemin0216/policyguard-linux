package main

func handler(c *gin.Context, db *gorm.DB) {
	id := c.Query("id")
	db.Raw("SELECT * FROM t WHERE id = " + id)
}
