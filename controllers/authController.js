const User = require("../models/User");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const generateAccessToken = (userId)=>
 jwt.sign({userId},process.env.ACCESS_SECRET,{expiresIn:"1m"});

const generateRefreshToken = (userId)=>
 jwt.sign({userId},process.env.REFRESH_SECRET,{expiresIn:"7d"});

exports.register = async(req,res)=>{
 try{
  const {name,email,password}=req.body;
  const existingUser=await User.findOne({email});
  if(existingUser) return res.status(400).json({message:"User already exists"});

  const hashedPassword=await bcrypt.hash(password,10);
  await new User({name,email,password:hashedPassword}).save();

  res.status(201).json({message:"User registered successfully"});
 }catch(error){
  res.status(500).json({error:error.message});
 }
};

exports.login = async(req,res)=>{
 try{
  const {email,password}=req.body;
  const user=await User.findOne({email});
  if(!user) return res.status(404).json({message:"User not found"});

  const isMatch=await bcrypt.compare(password,user.password);
  if(!isMatch) return res.status(401).json({message:"Invalid credentials"});

  const accessToken=generateAccessToken(user._id);
  const refreshToken=generateRefreshToken(user._id);

  user.refreshToken=refreshToken;
  await user.save();

  res.json({accessToken,refreshToken});
 }catch(error){
  res.status(500).json({error:error.message});
 }
};

exports.refreshToken = async(req,res)=>{
 try{
  const {refreshToken}=req.body;
  const user=await User.findOne({refreshToken});
  if(!user) return res.status(403).json({message:"Invalid refresh token"});

  jwt.verify(refreshToken,process.env.REFRESH_SECRET);

  const accessToken=generateAccessToken(user._id);
  res.json({accessToken});
 }catch(error){
  res.status(403).json({message:"Refresh token expired"});
 }
};
