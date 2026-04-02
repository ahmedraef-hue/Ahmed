// ===== Imports =====
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const multer = require('multer');
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const cloudinary = require('cloudinary').v2;
const Stripe = require('stripe');
const cookieParser = require('cookie-parser');
const { body, validationResult } = require('express-validator');

// ===== App Setup =====
const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: process.env.CLIENT_URL, credentials: true }));
app.use(helmet());
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 100 }));

// ===== ENV Check =====
if (!process.env.SECRET) throw new Error("SECRET missing");

// ===== DB =====
mongoose.connect(process.env.DB_URL)
  .then(() => console.log('MongoDB connected'))
  .catch(err => console.error(err));

// ===== Cloudinary =====
cloudinary.config({
  cloud_name: process.env.CLOUD_NAME,
  api_key: process.env.CLOUD_KEY,
  api_secret: process.env.CLOUD_SECRET
});
const storage = new CloudinaryStorage({
  cloudinary,
  params: { folder: 'my_app', allowed_formats: ['jpg','png','jpeg'] }
});
const upload = multer({ storage });

// ===== Stripe =====
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);

// ===== Models =====
const userSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['user','admin'], default: 'user' }
});
const User = mongoose.model('User', userSchema);

const productSchema = new mongoose.Schema({
  name: { type: String, required: true },
  price: { type: Number, required: true }
});
const Product = mongoose.model('Product', productSchema);

// ===== Utils =====
const asyncHandler = fn => (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);

// ===== Middleware =====
const authMiddleware = (req,res,next)=>{
  const token = req.headers.authorization?.split(' ')[1];
  if(!token) return res.status(401).json({ message:'Unauthorized' });
  try {
    req.user = jwt.verify(token, process.env.SECRET);
    next();
  } catch {
    res.status(401).json({ message:'Invalid token' });
  }
};

const adminOnly = (req,res,next)=>{
  if(req.user.role !== 'admin')
    return res.status(403).json({ message:'Forbidden' });
  next();
};

// ===== Auth Routes =====
app.post('/register',
  body('email').isEmail(),
  body('password').isLength({min:6}),
  asyncHandler(async (req,res)=>{
    const errors = validationResult(req);
    if(!errors.isEmpty()) return res.status(400).json({ errors: errors.array() });

    const { email,password } = req.body;

    const exists = await User.findOne({ email });
    if(exists) return res.status(400).json({ message:'Email already exists' });

    const hashed = await bcrypt.hash(password,10);
    await new User({ email,password:hashed }).save();

    res.json({ message:'Registered successfully' });
}));

app.post('/login',
  asyncHandler(async (req,res)=>{
    const { email,password } = req.body;

    const user = await User.findOne({ email });
    if(!user) return res.status(400).json({ message:'Invalid credentials' });

    const match = await bcrypt.compare(password,user.password);
    if(!match) return res.status(400).json({ message:'Invalid credentials' });

    const accessToken = jwt.sign(
      { email, role:user.role },
      process.env.SECRET,
      { expiresIn:'15m' }
    );

    const refreshToken = jwt.sign(
      { email, role:user.role },
      process.env.SECRET,
      { expiresIn:'7d' }
    );

    res.cookie('refreshToken', refreshToken, {
      httpOnly:true,
      secure:process.env.NODE_ENV==='production',
      sameSite:'Strict',
      maxAge:7*24*60*60*1000
    });

    res.json({ accessToken });
}));

app.post('/refresh-token', asyncHandler(async (req,res)=>{
  const token = req.cookies.refreshToken;
  if(!token) return res.status(401).json({ message:'No token' });

  try {
    const data = jwt.verify(token, process.env.SECRET);
    const accessToken = jwt.sign(
      { email:data.email, role:data.role },
      process.env.SECRET,
      { expiresIn:'15m' }
    );
    res.json({ accessToken });
  } catch {
    res.status(401).json({ message:'Invalid token' });
  }
}));

app.post('/logout',(req,res)=>{
  res.clearCookie('refreshToken');
  res.json({ message:'Logged out' });
});

// ===== Products =====
app.post('/products',
  authMiddleware,
  adminOnly,
  asyncHandler(async (req,res)=>{
    const { name,price } = req.body;
    const product = await new Product({ name,price }).save();
    res.json(product);
}));

// ===== Upload =====
app.post('/upload',
  authMiddleware,
  upload.single('image'),
  (req,res)=> res.json({ url:req.file.path })
);

// ===== Stripe =====
app.post('/checkout',
  authMiddleware,
  asyncHandler(async (req,res)=>{
    const items = await Product.find({ _id: { $in: req.body.ids } });

    const session = await stripe.checkout.sessions.create({
      payment_method_types:['card'],
      line_items: items.map(item=>({
        price_data:{
          currency:'usd',
          product_data:{ name:item.name },
          unit_amount:item.price*100
        },
        quantity:1
      })),
      mode:'payment',
      success_url:`${process.env.CLIENT_URL}/success`,
      cancel_url:`${process.env.CLIENT_URL}/cancel`
    });

    res.json({ url: session.url });
}));

// ===== Error Handler =====
app.use((err,req,res,next)=>{
  console.error(err);
  res.status(500).json({ message:'Server error' });
});

// ===== Start =====
const PORT = process.env.PORT || 5000;
app.listen(PORT,()=>console.log(`Server running on ${PORT}`));
