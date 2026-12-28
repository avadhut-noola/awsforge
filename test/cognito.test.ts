// test/cognito.test.ts
import { CognitoService } from '../src/services/cognito';
import { devConfig } from './dev-config';

// Test with development config
const cognitoService = new CognitoService(devConfig);

async function testLogin() {
  try {
    const res = await cognitoService.loginUser({
// These are test credentials, you can replace with yours
      username: "YOUR_USERNAME",
      password: "YOUR_Password",
    });
    
    console.log("Login successful:", res);
  } catch (err: any) {
    console.error("Login failed:", err.message);
  }
}

testLogin();
