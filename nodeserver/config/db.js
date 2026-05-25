import bcrypt from "bcryptjs";


const teamMembers = new Map()


export async function initializeUsers(){

if(teamMembers.size > 0 ) return ;

    const nestyadminpass = await bcrypt.hash("Nestyadmin@4545",10);//here 10 is number of hashing rounds to generate a secure salt
    const nestydevpass = await bcrypt.hash("Nestydev@4545",10)


    teamMembers.set("Rohan",{
        id:"1",
        username:"Rohan",
        password:nestydevpass,
        role:"developer"
    })
    teamMembers.set("Admin",{
        id:"2",
        username:"Admin",
        password:nestyadminpass,
        role:"admin"
    })

}
export async function verifyCredentials(username,password){

    const user = teamMembers.get(username);
    if(!user) return null;

    const isValid = await bcrypt.compare(password,user.password);
    if(!isValid) return null;

    const {password:_password,...userwithoutPassword} = user;
    return userwithoutPassword

}