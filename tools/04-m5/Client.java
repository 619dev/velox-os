package org.velox.lab;
import android.content.*;
import android.os.*;
public class Client extends android.app.Activity implements ServiceConnection {
    int deaths, peer;
    final Handler main=new Handler(Looper.getMainLooper());
    void connect(){
        if(!bindService(new Intent().setClassName("org.velox.m5v"+peer,"org.velox.lab.Server"),this,BIND_AUTO_CREATE))
            throw new IllegalStateException();
    }
    public void onCreate(Bundle b){super.onCreate(b);peer=3-IReading.VERSION;connect();}
    public void onServiceDisconnected(ComponentName c){}
    public void onServiceConnected(ComponentName c, IBinder b){
        try{
            if(b.queryLocalInterface("org.velox.lab.IReading")!=null) throw new AssertionError();
            int count=deaths==0?20:1;
            for(int i=0;i<count;i++){
                IReading r=IReading.Stub.asInterface(b);
                if(r.getInterfaceVersion()!=peer || r.read(0)!=73)throw new AssertionError();
                try{r.read(1);throw new AssertionError();}catch(SecurityException expected){}
                Parcel p=Parcel.obtain(),q=Parcel.obtain();
                p.writeInterfaceToken("org.velox.lab.IReading");
                boolean handled=b.transact(peer==1?2:1234,p,q,0);
                p.recycle();q.recycle();
                if(handled)throw new AssertionError();
            }
            for(int i=0;i<100;i++)if(IReading.Stub.asInterface(b).read(0)!=73)throw new AssertionError();
            b.linkToDeath(()->main.post(()->{
                unbindService(this);
                android.util.Log.i("V45","death "+(++deaths));
                main.postDelayed(this::connect,300);
            }),0);
            android.util.Log.i("V45","client="+IReading.VERSION+" server="+peer+" version+deny+unknown="+count+" reads=100 ready="+deaths);
        }catch(RemoteException e){throw new IllegalStateException(e);}
    }
}
