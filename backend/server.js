require("dotenv").config();
const express = require("express");
const cors = require("cors");
const mysql = require("mysql2");
const mysqlPromise = require("mysql2/promise");
const fs = require("fs");
const bcrypt = require("bcrypt");
const session = require("express-session");
const MySQLStore = require("express-mysql-session")(session);
const nodemailer = require("nodemailer");
const crypto = require("crypto");

// Brevo Email Configuration
const transporter = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT),
    secure: false,
    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    }
});

transporter.verify()
    .then(() => {
        console.log("Brevo SMTP connection successful!");
    })
    .catch((error) => {
        console.error("Brevo SMTP connection failed:", error.message);
    });

function normalizeAmazonProduct(product) {

    return {
        source: "Amazon",
        sourceProductId: product.asin,
        name: product.title,
        price: product.price,
        currency: product.currency_code || "INR",
        image: product.image,
        rating: product.rating,
        ratingCount: product.rating_count,
        inStock: product.in_stock,
        productUrl: `https://www.amazon.in/dp/${product.asin}`
    };

}

function normalizeFlipkartProduct(product) {
    return {
        source: "Flipkart",
        sourceProductId: product.product_id,
        name: product.title,
        price: product.price,
        currency: product.currency || "INR",
        image: product.image,
        rating: product.rating,
        ratingCount: product.rating_count,
        inStock: true,
        productUrl: product.url
    };
}

function isLoggedIn(req, res, next) {

    if (!req.session.user) {
        return res.status(401).json({
            message: "Please login first."
        });
    }

    next();
}

const app = express();

const allowedOrigins = [
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "https://pricepulse-rho-five.vercel.app",
    process.env.FRONTEND_URL
].filter(Boolean);

app.use(cors({
    origin: function (origin, callback) {
        if (!origin || allowedOrigins.includes(origin)) {
            callback(null, true);
        } else {
            console.error("Blocked CORS origin:", origin);
            callback(new Error("Not allowed by CORS"));
        }
    },
    credentials: true
}));

if (process.env.NODE_ENV === "production") {
    app.set("trust proxy", 1);
}

const sessionPool = mysqlPromise.createPool({
    host: process.env.DB_HOST || "localhost",
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || "PricePulse",

    ssl: process.env.DB_SSL === "true" ? {
        minVersion: "TLSv1.2",
        ca: fs.readFileSync(process.env.DB_SSL_CA)
    } : undefined
});

const sessionStore = new MySQLStore({}, sessionPool);

app.use(session({
    secret: process.env.SESSION_SECRET,
    store: sessionStore,
    resave: false,
    saveUninitialized: false,
    cookie: {
        maxAge: 1000 * 60 * 60,
        secure: process.env.NODE_ENV === "production",
        sameSite: process.env.NODE_ENV === "production" ? "none" : "lax"
    }
}));

app.use(express.json());


const db = mysql.createPool({
    host: process.env.DB_HOST || "localhost",
    user: process.env.DB_USER || "root",
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME || "PricePulse",
    port: Number(process.env.DB_PORT || 3306),

    ssl: process.env.DB_SSL === "true" ? {
        minVersion: "TLSv1.2",
        ca: fs.readFileSync(process.env.DB_SSL_CA)
    } : undefined,

    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,

    enableKeepAlive: true,
    keepAliveInitialDelay: 0
});

db.query(
    "SELECT DATABASE() AS db, @@hostname AS host, @@port AS port, @@server_uuid AS server_id",
    (err, results) => {
        if (err) {
            console.error("Database check failed:", err);
        } else {
            console.log("Backend database details:", results);
        }
    }
);

// Test database connection
db.getConnection((err, connection) => {
    if (err) {
        console.error("MySQL connection failed:", err);
        return;
    }

    console.log("MySQL connection pool is ready!");

    connection.release();
});


app.get("/", (req, res) => {
    res.send("PricePulse Backend is Running!");
});


app.post("/signup", async (req, res) => {

    const { name, email, password, confirmPassword } = req.body;

    // Check name
    if (!name || name.trim() === "") {
        return res.status(400).json({
            message: "Name is required."
        });
    }

    // Check email
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!email || !emailPattern.test(email)) {
        return res.status(400).json({
            message: "Please enter a valid email address."
        });
    }

    // Check password length
    if (!password || password.length < 6) {
        return res.status(400).json({
            message: "Password must be at least 6 characters long."
        });
    }

    // Check passwords match
    if (password !== confirmPassword) {
        return res.status(400).json({
            message: "Passwords do not match."
        });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Insert user into MySQL
    const sql = `
        INSERT INTO users (name, email, password)
        VALUES (?, ?, ?)
    `;

    db.query(sql, [name, email, hashedPassword], (err, result) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not create account."
            });
        }

        res.json({
            message: "Account created successfully!"
        });
    });
});

app.post("/login", async (req, res) => {

    const { email, password } = req.body;

    // Check email
    if (!email) {
        return res.status(400).json({
            message: "Email is required."
        });
    }

    // Check password
    if (!password) {
        return res.status(400).json({
            message: "Password is required."
        });
    }

    // Find user by email
    const sql = "SELECT * FROM users WHERE email = ?";

    db.query(sql, [email], async (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Something went wrong."
            });
        }

        // User not found
        if (results.length === 0) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        const user = results[0];

        // Compare entered password with hashed password
        const passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) {
            return res.status(401).json({
                message: "Invalid email or password."
            });
        }

        // Store user in session
        req.session.user = {
            id: user.id,
            name: user.name,
            email: user.email
        };

        res.json({
            message: "Login successful!",
            user: {
                id: user.id,
                name: user.name,
                email: user.email
            }
        });
    });
});


app.post("/watchlist", isLoggedIn, (req, res) => {

    const userId = req.session.user.id;

    const {
        product_id,
        target_price,
        name,
        category,
        description,
        image_url,
        seller,
        price,
        discount,
        source,
        sourceProductId,
        productUrl
    } = req.body;

    // Validate target price
    if (
        target_price !== undefined &&
        target_price !== null &&
        target_price !== "" &&
        (!Number.isFinite(Number(target_price)) ||
            Number(target_price) <= 0)
    ) {
        return res.status(400).json({
            message: "Invalid target price."
        });
    }

    const targetPrice =
        target_price === "" || target_price === undefined
            ? null
            : target_price;

    // Add product to the user's Watchlist
    function addToWatchlist(productId) {

        const sql = `
            INSERT INTO watchlist
            (user_id, product_id, target_price)
            VALUES (?, ?, ?)
        `;

        db.query(sql, [userId, productId, targetPrice], (err) => {

            if (err) {
                if (err.code === "ER_DUP_ENTRY") {
                    return res.status(409).json({
                        message: "Product already exists in your Watchlist."
                    });
                }

                console.log("Watchlist error:", err);

                return res.status(500).json({
                    message: "Could not add product to Watchlist."
                });
            }

            res.json({
                message: "Product added to Watchlist successfully!",
                product_id: productId
            });
        });
    }

    // CASE 1: Existing MySQL product
    if (product_id !== undefined) {

        const id = Number(product_id);

        if (!Number.isInteger(id) || id <= 0) {
            return res.status(400).json({
                message: "Invalid product ID."
            });
        }

        db.query(
            "SELECT id FROM products WHERE id = ?",
            [id],
            (err, results) => {

                if (err) {
                    return res.status(500).json({
                        message: "Could not verify product."
                    });
                }

                if (results.length === 0) {
                    return res.status(404).json({
                        message: "Product not found."
                    });
                }

                addToWatchlist(id);
            }
        );

        return;
    }

    // CASE 2: Live Amazon / Flipkart product
    if (!name || !name.trim()) {
        return res.status(400).json({
            message: "Product name is required."
        });
    }

    const productSource = source || seller;

    if (!productSource) {
        return res.status(400).json({
            message: "Product seller/source is required."
        });
    }

    const validPrice =
        Number.isFinite(Number(price)) && Number(price) > 0;

    const normalizedPrice = validPrice ? Number(price) : null;

    const normalizedDiscount =
        Number.isFinite(Number(discount)) && Number(discount) >= 0
            ? Number(discount)
            : 0;

    // Save seller price if available, then add to Watchlist
    function savePriceAndWatchlist(productId) {

        if (!validPrice) {
            return addToWatchlist(productId);
        }

        const priceSql = `
            INSERT INTO product_prices
            (product_id, seller, price, discount, product_url)
            VALUES (?, ?, ?, ?, ?)
        `;

        db.query(
            priceSql,
            [
                productId,
                productSource,
                normalizedPrice,
                normalizedDiscount,
                productUrl || null
            ],
            (err) => {

                if (err) {
                    console.log("Product price error:", err);

                    return res.status(500).json({
                        message: "Could not save product price."
                    });
                }

                addToWatchlist(productId);
            }
        );
    }

    // Save source information
    function saveSourceAndPrice(productId) {

        if (!sourceProductId) {
            return savePriceAndWatchlist(productId);
        }

        const sourceSql = `
            INSERT INTO product_sources
            (product_id, source, source_product_id, product_url)
            VALUES (?, ?, ?, ?)
        `;

        db.query(
            sourceSql,
            [
                productId,
                productSource,
                String(sourceProductId),
                productUrl || null
            ],
            (err) => {

                if (err) {
                    console.log("Product source error:", err);

                    return res.status(500).json({
                        message: "Could not save product source."
                    });
                }

                savePriceAndWatchlist(productId);
            }
        );
    }

    // Create a new MySQL product
    function createProduct() {

        const productSql = `
            INSERT INTO products
            (name, category, description, image_url)
            VALUES (?, ?, ?, ?)
        `;

        db.query(
            productSql,
            [
                name.trim(),
                category || "Other",
                description || null,
                image_url || null
            ],
            (err, result) => {

                if (err) {
                    console.log("Product creation error:", err);

                    return res.status(500).json({
                        message: "Could not save product."
                    });
                }

                saveSourceAndPrice(result.insertId);
            }
        );
    }

    // Check whether this live product is already saved
    if (sourceProductId) {

        const findSql = `
            SELECT product_id
            FROM product_sources
            WHERE source = ?
            AND source_product_id = ?
            LIMIT 1
        `;

        db.query(
            findSql,
            [productSource, String(sourceProductId)],
            (err, results) => {

                if (err) {
                    console.log("Product lookup error:", err);

                    return res.status(500).json({
                        message: "Could not check existing product."
                    });
                }

                if (results.length > 0) {

                    return savePriceAndWatchlist(
                        results[0].product_id
                    );
                }

                createProduct();
            }
        );

    } else {
        createProduct();
    }

});


app.get("/watchlist", isLoggedIn, (req, res) => {

    const userId = req.session.user.id;

    const sql = `
        SELECT
            w.id AS watchlist_id,
            w.product_id,
            w.target_price,
            w.created_at,
            p.name,
            p.category,
            p.description,
            p.image_url,

            (
                SELECT pp.price
                FROM product_prices pp
                WHERE pp.product_id = p.id
                ORDER BY pp.created_at DESC, pp.id DESC
                LIMIT 1
            ) AS current_price,

            (
                SELECT pp.seller
                FROM product_prices pp
                WHERE pp.product_id = p.id
                ORDER BY pp.created_at DESC, pp.id DESC
                LIMIT 1
            ) AS seller
        FROM watchlist w
        JOIN products p ON w.product_id = p.id
        WHERE w.user_id = ?
        ORDER BY w.created_at DESC
    `;

    db.query(sql, [userId], (err, results) => {

        if (err) {
            console.log("Watchlist error:", err);

            return res.status(500).json({
                message: "Could not fetch Watchlist."
            });
        }

        res.json(results);

    });
});

app.delete("/watchlist/:productId", isLoggedIn, (req, res) => {

    const userId = req.session.user.id;
    const productId = req.params.productId;

    const sql = `
        DELETE FROM watchlist
        WHERE user_id = ? AND product_id = ?
    `;

    db.query(sql, [userId, productId], (err, result) => {

        if (err) {
            console.log("Watchlist error:", err);

            return res.status(500).json({
                message: "Could not remove product."
            });
        }

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Product not found in your Watchlist."
            });
        }

        res.json({
            message: "Product removed successfully!"
        });

    });
});

app.put("/watchlist/:productId", isLoggedIn, (req, res) => {

    const userId = req.session.user.id;
    const productId = req.params.productId;
    const { target_price } = req.body;

    if (
        target_price === null ||
        target_price === undefined ||
        target_price === "" ||
        !Number.isFinite(Number(target_price)) ||
        Number(target_price) <= 0
    ) {
        return res.status(400).json({
            message: "Please enter a valid target price."
        });
    }

    const sql = `
        UPDATE watchlist
        SET target_price = ?
        WHERE user_id = ? AND product_id = ?
    `;

    db.query(sql, [target_price, userId, productId], (err, result) => {

        if (err) {
            console.log("Watchlist error:", err);

            return res.status(500).json({
                message: "Could not update target price."
            });
        }

        if (result.affectedRows === 0) {
            return res.status(404).json({
                message: "Product not found in your Watchlist."
            });
        }

        res.json({
            message: "Target price updated successfully!"
        });

    });
});

app.get("/check-session", (req, res) => {

    if (req.session.user) {
        res.json({
            loggedIn: true,
            user: req.session.user
        });
    } else {
        res.json({
            loggedIn: false
        });
    }
});

app.post("/logout", (req, res) => {

    req.session.destroy((err) => {

        if (err) {
            return res.status(500).json({
                message: "Could not log out."
            });
        }

        res.clearCookie("connect.sid");

        res.json({
            message: "Logged out successfully!"
        });
    });
});

app.get("/products", (req, res) => {

    const search = req.query.search;
    const category = req.query.category;

    let sql = `
        SELECT
            p.id,
            p.name,
            p.category,
            p.description,
            p.image_url,
            p.created_at,
            pp.price,
            pp.seller,
            pp.discount
        FROM products p
        LEFT JOIN product_prices pp
            ON p.id = pp.product_id
        WHERE pp.price = (
            SELECT MIN(pp2.price)
            FROM product_prices pp2
            WHERE pp2.product_id = p.id
        )
    `;

    let conditions = [];
    let values = [];

    if (search && search.trim() !== "") {

        conditions.push(`
            (
                p.name LIKE ?
                OR p.category LIKE ?
            )
        `);

        const searchValue = `%${search}%`;

        values.push(searchValue, searchValue);
    }

    if (category && category.trim() !== "") {

        conditions.push("p.category = ?");

        values.push(category);
    }

    if (conditions.length > 0) {

        sql += " AND " + conditions.join(" AND ");

    }

    db.query(sql, values, (err, results) => {

        if (err) {

            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch products."
            });

        }

        res.json(results);

    });

});

app.get("/products/find", (req, res) => {

    const name = req.query.name;

    if (!name) {
        return res.status(400).json({
            message: "Product name is required."
        });
    }

    const sql = `
        SELECT *
        FROM products
        WHERE name = ?
        LIMIT 1
    `;

    db.query(sql, [name], (err, results) => {

        if (err) {

            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not find product."
            });

        }

        if (results.length === 0) {

            return res.json({
                found: false
            });

        }

        res.json({
            found: true,
            product: results[0]
        });

    });

});

app.post("/products", (req, res) => {

    const {
        name,
        category,
        description,
        imageUrl
    } = req.body;

    if (!name || !category) {
        return res.status(400).json({
            message: "Product name and category are required."
        });
    }

    const sql = `
        INSERT INTO products
        (name, category, description, image_url)
        VALUES (?, ?, ?, ?)
    `;

    db.query(
        sql,
        [
            name,
            category,
            description || null,
            imageUrl || null
        ],
        (err, result) => {

            if (err) {

                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not create product."
                });

            }

            res.json({
                message: "Product created successfully.",
                productId: result.insertId
            });

        }
    );

});

app.get("/products/:id", (req, res) => {

    const productId = req.params.id;

    const sql = `
        SELECT
            p.id,
            p.name,
            p.category,
            p.description,
            p.image_url,
            p.created_at,
            pp.price,
            pp.seller,
            pp.discount
        FROM products p
        LEFT JOIN product_prices pp
            ON p.id = pp.product_id
        WHERE p.id = ?
        AND pp.price = (
            SELECT MIN(pp2.price)
            FROM product_prices pp2
            WHERE pp2.product_id = p.id
        )
    `;

    db.query(sql, [productId], (err, results) => {

        if (err) {

            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch product."
            });

        }

        if (results.length === 0) {

            return res.status(404).json({
                message: "Product not found."
            });

        }

        res.json(results[0]);

    });

});

app.get("/products/:id/prices", (req, res) => {

    const productId = req.params.id;

    const sql = `
        SELECT *
        FROM product_prices
        WHERE product_id = ?
        ORDER BY price ASC
    `;

    db.query(sql, [productId], (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch seller prices."
            });
        }

        res.json(results);

    });

});

app.put("/products/:id/prices/:seller", (req, res) => {

    const productId = req.params.id;
    const seller = req.params.seller;

    const { price, discount } = req.body;

    if (price === undefined) {
        return res.status(400).json({
            message: "Price is required."
        });
    }

    const sql = `
        UPDATE product_prices
        SET price = ?, discount = ?
        WHERE product_id = ?
        AND seller = ?
    `;

    db.query(
        sql,
        [price, discount || 0, productId, seller],
        (err, result) => {

            if (err) {
                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not update product price."
                });
            }

            if (result.affectedRows === 0) {
                return res.status(404).json({
                    message: "Product seller combination not found."
                });
            }

            res.json({
                message: "Product price updated successfully."
            });

        }
    );

});

app.get("/products/:id/price-history", (req, res) => {

    const productId = req.params.id;

    const sql = `
        SELECT
            seller,
            price,
            recorded_at
        FROM price_history
        WHERE product_id = ?
        ORDER BY recorded_at ASC
    `;

    db.query(sql, [productId], (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch price history."
            });
        }

        res.json(results);

    });

});

app.get("/products/:id/price-insights", (req, res) => {

    const productId = req.params.id;

    const sql = `
        SELECT
            MIN(price) AS lowestPrice,
            MAX(price) AS highestPrice,
            AVG(price) AS averagePrice
        FROM price_history
        WHERE product_id = ?
    `;

    db.query(sql, [productId], (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch price insights."
            });
        }

        res.json(results[0]);

    });

});

app.get("/products/:id/buy-wait", (req, res) => {

    const productId = req.params.id;

    const sql = `
        SELECT
            MIN(price) AS lowestPrice,
            MAX(price) AS highestPrice,
            AVG(price) AS averagePrice
        FROM price_history
        WHERE product_id = ?
    `;

    db.query(sql, [productId], (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not calculate buy-wait insight."
            });
        }

        const data = results[0];

        if (data.lowestPrice === null) {
            return res.status(404).json({
                message: "No price history found for this product."
            });
        }

        const lowestPrice = Number(data.lowestPrice);
        const highestPrice = Number(data.highestPrice);
        const averagePrice = Number(data.averagePrice);

        const latestSql = `
            SELECT price
            FROM price_history
            WHERE product_id = ?
            ORDER BY recorded_at DESC
            LIMIT 1
        `;

        db.query(latestSql, [productId], (err, latestResults) => {

            if (err) {
                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not fetch current price."
                });
            }

            if (latestResults.length === 0) {
                return res.status(404).json({
                    message: "No current price found."
                });
            }

            const currentPrice = Number(latestResults[0].price);

            // Calculate where the current price lies
            // between the historical lowest and highest price.

            const priceRange =
                highestPrice - lowestPrice;

            let pricePosition = 0;

            if (priceRange > 0) {

                pricePosition =
                    ((currentPrice - lowestPrice) / priceRange) * 100;

            }

            let decision;
            let message;

            if (pricePosition <= 30) {

                decision = "BUY";

                message =
                    "The current price is close to the historical lowest price.";

            } else if (pricePosition <= 70) {

                decision = "CONSIDER";

                message =
                    "The current price is around the middle of its historical price range.";

            } else {

                decision = "WAIT";

                message =
                    "The current price is close to the historical highest price.";

            }

            res.json({

                currentPrice: currentPrice,

                lowestPrice: lowestPrice,

                highestPrice: highestPrice,

                averagePrice:
                    Number(averagePrice.toFixed(2)),

                pricePosition:
                    Number(pricePosition.toFixed(2)),

                decision: decision,

                message: message

            });

        });

    });

});

app.get("/categories", (req, res) => {
    res.send("Categories data will come here.");
});

app.get("/about", (req, res) => {
    res.send("Welcome to PricePulse.");
});

app.get("/analytics/overview", (req, res) => {

    const sql = `
        SELECT
            MIN(price) AS lowestPrice,
            AVG(price) AS averagePrice,
            MAX(discount) AS highestDiscount,
            COUNT(DISTINCT product_id) AS totalProducts
        FROM product_prices
    `;

    db.query(sql, (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch analytics data."
            });
        }

        res.json(results[0]);
    });
});

app.get("/analytics/products", (req, res) => {

    const sql = `
        SELECT
            p.id,
            p.name,
            p.category,
            MIN(pp.price) AS lowestPrice,
            MAX(pp.price) AS highestPrice,
            AVG(pp.price) AS averagePrice,
            (MAX(pp.price) - MIN(pp.price)) AS savings
        FROM products p
        JOIN product_prices pp
            ON p.id = pp.product_id
        GROUP BY p.id, p.name, p.category
        ORDER BY savings DESC
    `;

    db.query(sql, (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch product analytics."
            });
        }

        res.json(results);
    });
});

app.get("/analytics/categories", (req, res) => {

    const sql = `
        SELECT
            category,
            COUNT(*) AS totalProducts,
            MIN(lowestPrice) AS lowestPrice,
            AVG(productAveragePrice) AS averagePrice,
            MAX(highestDiscount) AS highestDiscount
        FROM (

            SELECT
                p.id,
                p.category,
                AVG(pp.price) AS productAveragePrice,
                MIN(pp.price) AS lowestPrice,
                MAX(pp.discount) AS highestDiscount

            FROM products p

            JOIN product_prices pp
                ON p.id = pp.product_id

            GROUP BY p.id, p.category

        ) AS productStats

        GROUP BY category

        ORDER BY averagePrice ASC
    `;

    db.query(sql, (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch category analytics."
            });
        }

        res.json(results);
    });
});

app.get("/analytics/deals", (req, res) => {

    const sql = `
        SELECT
            p.id,
            p.name,
            p.category,
            pp.price,
            pp.seller,
            pp.discount
        FROM products p
        JOIN product_prices pp
            ON p.id = pp.product_id
        WHERE pp.discount = (
            SELECT MAX(pp2.discount)
            FROM product_prices pp2
            WHERE pp2.product_id = p.id
        )
        ORDER BY pp.discount DESC, pp.price ASC
    `;

    db.query(sql, (err, results) => {

        if (err) {
            console.log("Database error:", err);

            return res.status(500).json({
                message: "Could not fetch best deals."
            });
        }

        res.json(results);
    });
});

app.get("/amazon-search", async (req, res) => {

    try {

        const query = req.query.query;

        if (!query) {
            return res.status(400).json({
                message: "Search query is required."
            });
        }

        const response = await fetch(
            "https://api.reefapi.com/amazon/v1/search",
            {
                method: "POST",
                headers: {
                    "x-api-key": process.env.REEF_KEY,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    query: query,
                    marketplace: "in"
                })
            }
        );

        const data = await response.json();

        console.log("AMAZON RAW PRODUCT:");
        console.log(
            JSON.stringify(data.data.results?.[0], null, 2)
        );
        if (
            data.data &&
            data.data.results &&
            Array.isArray(data.data.results)
        ) {

            data.data.results =
                data.data.results.map(normalizeAmazonProduct);

        }

        res.json(data);

    } catch (error) {

        console.log("Amazon Search API error:", error);

        res.status(500).json({
            message: "Could not search Amazon."
        });

    }

});


// Flipkart Search API
app.get("/flipkart-search", async (req, res) => {
    try {
        const query = req.query.query;

        if (!query) {
            return res.status(400).json({
                message: "Search query is required."
            });
        }

        const response = await fetch(
            "https://api.reefapi.com/flipkart/v1/search",
            {
                method: "POST",
                headers: {
                    "x-api-key": process.env.REEF_KEY,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    query: query,
                    marketplace: "in"
                })
            }
        );

        const data = await response.json();

        console.log("FLIPKART RAW PRODUCT:");
        console.log(
            JSON.stringify(data.data.results?.[0], null, 2)
        );
        if (
            data.data &&
            data.data.results &&
            Array.isArray(data.data.results)
        ) {
            data.data.results =
                data.data.results.map(normalizeFlipkartProduct);
        }

        res.json(data);

    } catch (error) {
        console.log("Flipkart Search API error:", error);

        res.status(500).json({
            message: "Could not search Flipkart."
        });
    }
});

app.get("/amazon-offers", async (req, res) => {

    try {

        const asin = req.query.asin;

        if (!asin) {
            return res.status(400).json({
                message: "ASIN is required."
            });
        }

        const response = await fetch(
            "https://api.reefapi.com/amazon/v1/product/offers",
            {
                method: "POST",
                headers: {
                    "x-api-key": process.env.REEF_KEY,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    asin: asin,
                    marketplace: "in"
                })
            }
        );

        const data = await response.json();

        res.json(data);

    } catch (error) {

        console.log("Amazon Offers API error:", error);

        res.status(500).json({
            message: "Could not fetch Amazon offers."
        });

    }

});

app.get("/reef-test", async (req, res) => {

    try {

        const response = await fetch(
            "https://api.reefapi.com/amazon/v1/product/offers",
            {
                method: "POST",
                headers: {
                    "x-api-key": process.env.REEF_KEY,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    asin: "B0CS69QQTG",
                    marketplace: "in"
                })
            }
        );

        const data = await response.json();

        res.json(data);

    } catch (error) {

        console.log("ReefAPI error:", error);

        res.status(500).json({
            message: "Could not connect to ReefAPI."
        });

    }

});

app.get("/flipkart-test", async (req, res) => {
    try {
        const response = await fetch(
            "https://api.reefapi.com/flipkart/v1/search",
            {
                method: "POST",
                headers: {
                    "x-api-key": process.env.REEF_KEY,
                    "content-type": "application/json"
                },
                body: JSON.stringify({
                    query: "iPhone 15",
                    marketplace: "in"
                })
            }
        );

        const data = await response.json();

        res.json(data);

    } catch (error) {
        console.log("Flipkart ReefAPI error:", error);

        res.status(500).json({
            message: "Could not connect to Flipkart ReefAPI."
        });
    }
});

app.post("/product-sources", (req, res) => {

    const {
        productId,
        source,
        sourceProductId,
        productUrl
    } = req.body;

    if (!productId || !source || !sourceProductId) {
        return res.status(400).json({
            message: "Product source information is required."
        });
    }

    const sql = `
        INSERT INTO product_sources
        (product_id, source, source_product_id, product_url)
        VALUES (?, ?, ?, ?)
    `;

    db.query(
        sql,
        [productId, source, sourceProductId, productUrl || null],
        (err, result) => {

            if (err) {

                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not save product source."
                });

            }

            res.json({
                message: "Product source saved successfully.",
                sourceId: result.insertId
            });

        }
    );

});

app.get("/product-sources/:source/:sourceProductId", (req, res) => {

    const source = req.params.source;
    const sourceProductId = req.params.sourceProductId;

    const sql = `
        SELECT *
        FROM product_sources
        WHERE source = ?
        AND source_product_id = ?
    `;

    db.query(
        sql,
        [source, sourceProductId],
        (err, results) => {

            if (err) {

                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not check product source."
                });

            }

            if (results.length === 0) {

                return res.json({
                    exists: false
                });

            }

            res.json({
                exists: true,
                source: results[0]
            });

        }
    );

});


app.post("/resolve-product", (req, res) => {

    const {
        source,
        sourceProductId,
        name,
        price,
        image,
        productUrl
    } = req.body;

    if (!source || !sourceProductId || !name) {
        return res.status(400).json({
            message: "Source, source product ID and name are required."
        });
    }

    // Step 1: Check whether this retailer product is already mapped
    const checkSourceSQL = `
        SELECT product_id
        FROM product_sources
        WHERE source = ? AND source_product_id = ?
        LIMIT 1
    `;

    db.query(checkSourceSQL, [source, sourceProductId], (err, results) => {

        if (err) {
            console.log("Source check error:", err);
            return res.status(500).json({ message: "Source check failed." });
        }

        if (results.length > 0) {
            return savePrice(results[0].product_id);
        }

        // Step 2: Find an existing product with the exact same name
        const findProductSQL = `
            SELECT id
            FROM products
            WHERE LOWER(name) = LOWER(?)
            LIMIT 1
        `;

        db.query(findProductSQL, [name], (err, products) => {

            if (err) {
                console.log("Product search error:", err);
                return res.status(500).json({ message: "Product search failed." });
            }

            if (products.length > 0) {
                return saveMapping(products[0].id);
            }

            // Step 3: Create a new product if it doesn't exist
            const insertProductSQL = `
                INSERT INTO products
                (name, category, description, image_url)
                VALUES (?, ?, ?, ?)
            `;

            db.query(
                insertProductSQL,
                [name, "General", "Product discovered through " + source, image || null],
                (err, result) => {

                    if (err) {
                        console.log("Product creation error:", err);
                        return res.status(500).json({
                            message: "Could not create product."
                        });
                    }

                    saveMapping(result.insertId);
                }
            );
        });
    });

    // Step 4: Save retailer mapping
    function saveMapping(productId) {

        const mappingSQL = `
            INSERT IGNORE INTO product_sources
            (product_id, source, source_product_id, product_url)
            VALUES (?, ?, ?, ?)
        `;

        db.query(
            mappingSQL,
            [productId, source, sourceProductId, productUrl || null],
            (err) => {

                if (err) {
                    console.log("Mapping error:", err);
                    return res.status(500).json({
                        message: "Could not save product mapping."
                    });
                }

                savePrice(productId);
            }
        );
    }

    // Step 5: Save retailer price
    function savePrice(productId) {

        const hasPrice =
            price !== null &&
            price !== undefined &&
            price !== "" &&
            Number.isFinite(Number(price)) &&
            Number(price) >= 0;

        if (!hasPrice) {
            return res.json({
                message: "Product linked successfully. Price unavailable.",
                productId
            });
        }

        const priceSQL = `
            INSERT INTO product_prices
            (product_id, seller, price, discount, product_url)
            VALUES (?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                price = VALUES(price),
                product_url = VALUES(product_url)
        `;

        db.query(
            priceSQL,
            [productId, source, Number(price), 0, productUrl || null],
            (err) => {

                if (err) {
                    console.log("Price saving error:", err);
                    return res.status(500).json({
                        message: "Product linked, but price could not be saved."
                    });
                }

                res.json({
                    message: "Product linked successfully.",
                    productId
                });
            }
        );
    }
});


app.post("/product-prices", (req, res) => {

    const {
        productId,
        seller,
        price,
        discount,
        productUrl
    } = req.body;

    if (!productId || !seller || price === undefined) {
        return res.status(400).json({
            message: "Product ID, seller and price are required."
        });
    }

    const sql = `
        INSERT INTO product_prices
        (product_id, seller, price, discount, product_url)
        VALUES (?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE
            price = VALUES(price),
            discount = VALUES(discount),
            product_url = VALUES(product_url)
    `;

    db.query(
        sql,
        [
            productId,
            seller,
            price,
            discount || 0,
            productUrl || null
        ],
        (err, result) => {

            if (err) {

                console.log("Database error:", err);

                return res.status(500).json({
                    message: "Could not save product price."
                });

            }

            res.json({
                message: "Product price saved successfully."
            });

        }
    );

});



app.post("/contact", async (req, res) => {
    try {
        const { name, email, subject, message } = req.body;

        // Check that all fields are provided
        if (
            !name?.trim() ||
            !email?.trim() ||
            !subject?.trim() ||
            !message?.trim()
        ) {
            return res.status(400).json({
                success: false,
                message: "Please fill in all fields."
            });
        }

        // Basic email format validation
        const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

        if (!emailPattern.test(email.trim())) {
            return res.status(400).json({
                success: false,
                message: "Please enter a valid email address."
            });
        }

        // Save message in database
        const sql = `
            INSERT INTO contact_messages
                (name, email, subject, message)
            VALUES (?, ?, ?, ?)
        `;

        await db.promise().execute(sql, [
            name.trim(),
            email.trim(),
            subject.trim(),
            message.trim()
        ]);

        console.log("Contact message saved successfully!");

        // Send email notification through Brevo
        try {
            await transporter.sendMail({
                from: process.env.MAIL_FROM,
                to: process.env.MAIL_FROM,
                replyTo: email.trim(),
                subject: `New Contact Us Message: ${subject.trim()}`,
                text: `
New message received on PricePulse!

Name: ${name.trim()}
Email: ${email.trim()}
Subject: ${subject.trim()}

Message:
${message.trim()}
                `
            });

            console.log("Contact notification email sent successfully!");

        } catch (mailError) {
            console.error("Contact notification email failed:", mailError.message);
        }

        return res.status(201).json({
            success: true,
            message: "Your message has been submitted successfully."
        });

    } catch (error) {
        console.error("Contact form error:", error);

        return res.status(500).json({
            success: false,
            message: "Could not submit your message. Please try again."
        });
    }
});


app.post("/forgot-password", async (req, res) => {
    try {
        const { email } = req.body;

        if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
            return res.status(400).json({
                message: "Please enter a valid email address."
            });
        }

        const cleanEmail = email.trim().toLowerCase();

        // Find registered user
        const [users] = await db.promise().query(
            "SELECT id FROM users WHERE email = ?",
            [cleanEmail]
        );

        // Same response whether the account exists or not
        const genericMessage =
            "If an account exists with this email, a password reset link will be sent.";

        if (users.length === 0) {
            return res.json({ message: genericMessage });
        }

        const userId = users[0].id;

        // Generate secure random token
        const resetToken = crypto.randomBytes(32).toString("hex");

        // Store only the SHA-256 hash
        const tokenHash = crypto
            .createHash("sha256")
            .update(resetToken)
            .digest("hex");

        // Remove older reset requests for this user
        await db.promise().query(
            "DELETE FROM password_resets WHERE user_id = ?",
            [userId]
        );

        // Token expires after 15 minutes
        await db.promise().query(
            `INSERT INTO password_resets
            (user_id, token_hash, expires_at)
            VALUES (?, ?, DATE_ADD(UTC_TIMESTAMP(), INTERVAL 15 MINUTE))`,
            [userId, tokenHash]
        );

        const frontendURL = process.env.FRONTEND_URL.replace(/\/$/, "");

        const resetLink =
            `${frontendURL}/reset-password.html?token=${resetToken}`;

        // Send reset email through Brevo
        try {
            await transporter.sendMail({
                from: `"PricePulse" <${process.env.MAIL_FROM}>`,
                to: cleanEmail,
                subject: "Reset Your PricePulse Password",
                html: `
                    <div style="font-family: Arial, sans-serif; padding: 20px;">
                        <h2>Password Reset Request</h2>

                        <p>Hello,</p>

                        <p>We received a request to reset your PricePulse account password.</p>

                        <p>Click the button below to create a new password:</p>

                        <a href="${resetLink}"
                           style="display:inline-block;
                           padding:12px 20px;
                           background:#2563eb;
                           color:white;
                           text-decoration:none;
                           border-radius:6px;">
                           Reset Password
                        </a>

                        <p>This link will expire in 15 minutes.</p>

                        <p>If you did not request this, you can safely ignore this email.</p>

                        <p>Regards,<br>PricePulse Team</p>
                    </div>
                `
            });

            console.log("Password reset email sent successfully.");

        } catch (emailError) {
            console.error("Password reset email failed:", emailError.message);

            await db.promise().query(
                "DELETE FROM password_resets WHERE token_hash = ?",
                [tokenHash]
            );
        }

        return res.json({ message: genericMessage });

    } catch (error) {
        console.error("Forgot password error:", error);

        return res.status(500).json({
            message: "Something went wrong. Please try again later."
        });
    }
});


app.post("/reset-password", async (req, res) => {
    let connection;

    try {
        const { token, newPassword } = req.body;

        // Validate input
        if (!token || !newPassword) {
            return res.status(400).json({
                message: "Token and new password are required."
            });
        }

        if (!/^[a-f0-9]{64}$/i.test(token)) {
            return res.status(400).json({
                message: "Invalid or expired reset link."
            });
        }

        if (newPassword.length < 8) {
            return res.status(400).json({
                message: "Password must contain at least 8 characters."
            });
        }

        // Hash the reset token
        const tokenHash = crypto
            .createHash("sha256")
            .update(token)
            .digest("hex");

        connection = await db.promise().getConnection();

        await connection.beginTransaction();

        // Find a valid, unused, non-expired token
        const [resetRecords] = await connection.query(
            `SELECT user_id
             FROM password_resets
             WHERE token_hash = ?
             AND used_at IS NULL
             AND expires_at > UTC_TIMESTAMP()
             FOR UPDATE`,
            [tokenHash]
        );

        if (resetRecords.length === 0) {
            await connection.rollback();

            return res.status(400).json({
                message: "This reset link is invalid or has expired. Please request a new one."
            });
        }

        const userId = resetRecords[0].user_id;

        // Hash the new password
        const hashedPassword = await bcrypt.hash(newPassword, 10);

        // Update user's password
        await connection.query(
            "UPDATE users SET password = ? WHERE id = ?",
            [hashedPassword, userId]
        );

        // Invalidate all reset links for this user
        await connection.query(
            "DELETE FROM password_resets WHERE user_id = ?",
            [userId]
        );

        await connection.commit();

        return res.json({
            message: "Your password has been reset successfully. Please log in."
        });

    } catch (error) {
        if (connection) {
            await connection.rollback();
        }

        console.error("Reset password error:", error.message);

        return res.status(500).json({
            message: "Could not reset your password. Please try again."
        });

    } finally {
        if (connection) {
            connection.release();
        }
    }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
    console.log(`PricePulse Backend is running on port ${PORT}`);
});