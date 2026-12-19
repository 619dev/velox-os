package org.velox.lab;
import android.os.*;
public class Server extends android.app.Service {
    static { System.loadLibrary("reading"); }
    static native int query(boolean trusted, int field);
    public IBinder onBind(android.content.Intent intent) {
        return new IReading.Stub() {
            public int getInterfaceVersion(){return VERSION;}
            public int read(int field){
                int result=query(getPackageManager().checkSignatures(getApplicationInfo().uid,
                    Binder.getCallingUid())==0,field);
                if(result<0) throw new SecurityException();
                return result;
            }
            public String unit(){read(0);return "percent";}
        };
    }
}
