// import jwt from 'jsonwebtoken';
// import dotenv from 'dotenv';
// import { verifyAccessToken } from '../utils/generatetokens.js';
// dotenv.config();

// const JWT_SECRET = process.env.JWT_SECRET;

// export default function authenticateToken(req, res, next) {
//     const authHeader = req.headers['authorization'];
//     const token = authHeader && authHeader.split(' ')[1];
    
//     if (!token) {
//         return res.status(401).json({
//             success: false,
//             error: "Access token required. Please login first."
//         });
//     }

//     const verify = verifyAccessToken(token);

//     const { username } = verify;

//     req.user = { username };

//     if(!verify){
//         return  res.status(401).json({
//             success:false,
//             error:"Invalid access token"
//         })
//     }

//     req.user= verify


//     next();
    
    
// }
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import { verifyAccessToken } from '../utils/generatetokens.js';
dotenv.config();

const JWT_SECRET = process.env.JWT_SECRET;

export default function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({
            success: false,
            error: "Access token required. Please login first."
        });
    }

    const verify = verifyAccessToken(token);

   

    if(!verify){
        return  res.status(401).json({
            success:false,
            error:"Invalid access token"
        })
    }

    req.user= verify


    next();
    
    
}