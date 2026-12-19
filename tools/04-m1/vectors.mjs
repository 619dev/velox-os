import {readFileSync} from "node:fs";
import {vector} from "./contract.ts";
for(const line of readFileSync("vectors.txt","utf8").trim().split("\n")){
    const [name,...fields]=line.split(" ");
    const expected=fields.pop();
    const got=vector(fields.map(Number));
    if(got!==expected) throw Error(name+" "+got+" != "+expected);
    console.log("VECTOR",name,got);
}
