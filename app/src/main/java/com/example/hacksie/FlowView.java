package com.example.hacksie;
import android.content.Context;
import android.graphics.*;
import android.view.View;
import org.json.*;
import java.util.*;

final class FlowView extends View {
    private final Map<Integer,JSONObject> nodes=new LinkedHashMap<>();
    private final Map<Integer,List<Integer>> children=new HashMap<>();
    private final Map<Integer,PointF> positions=new LinkedHashMap<>();
    private final Paint p=new Paint(3);private int root=-1;private final int me;
    FlowView(Context c,JSONArray participants,int current){super(c);me=current;if(participants!=null)for(int i=0;i<participants.length();i++){JSONObject n=participants.optJSONObject(i);if(n==null)continue;int id=n.optInt("assignment_id");nodes.put(id,n);if(n.isNull("parent_id"))root=id;else children.computeIfAbsent(n.optInt("parent_id"),k->new ArrayList<>()).add(id);}setContentDescription("Arbore de delegare, verde finalizat, mov în lucru");}
    private List<Integer> kids(int id){return children.getOrDefault(id,Collections.emptyList());}
    private int leaves(int id){int n=0;for(int k:kids(id))n+=leaves(k);return Math.max(1,n);}
    private int depth(int id){int n=1;for(int k:kids(id))n=Math.max(n,1+depth(k));return n;}
    @Override protected void onMeasure(int w,int h){setMeasuredDimension(MeasureSpec.getSize(w),Ui.dp(getContext(),root<0?24:depth(root)*76+12));}
    private void place(int id,float l,float r,int level){positions.put(id,new PointF((l+r)/2,Ui.dp(getContext(),26+level*76)));float x=l;for(int k:kids(id)){float end=x+(r-l)*leaves(k)/leaves(id);place(k,x,end,level+1);x=end;}}
    @Override protected void onDraw(Canvas c){super.onDraw(c);if(root<0)return;positions.clear();place(root,0,getWidth(),0);float r=Ui.dp(getContext(),16);boolean dark=(getResources().getConfiguration().uiMode&0x30)==0x20;
        p.setColor(dark?0xffbda9ef:0xff7660a7);p.setStrokeWidth(Ui.dp(getContext(),2));p.setStyle(Paint.Style.STROKE);
        for(int id:nodes.keySet()){PointF a=positions.get(id);if(a==null)continue;for(int k:kids(id)){PointF b=positions.get(k);if(b==null)continue;float start=a.y+Ui.dp(getContext(),33),end=b.y-r-2,mid=(start+end)/2;Path line=new Path();line.moveTo(a.x,start);line.lineTo(a.x,mid);line.lineTo(b.x,mid);line.lineTo(b.x,end);c.drawPath(line,p);c.drawLine(b.x-5,end-6,b.x,end,p);c.drawLine(b.x+5,end-6,b.x,end,p);}}
        p.setStyle(Paint.Style.FILL);p.setTextAlign(Paint.Align.CENTER);for(int id:positions.keySet()){JSONObject n=nodes.get(id);if(n==null)continue;PointF q=positions.get(id);boolean done="completed".equals(n.optString("status"));String name=n.optString("user_name","?");if(name.isEmpty())name="?";p.setColor(done?0xff247a4a:0xff6850a4);c.drawCircle(q.x,q.y,r,p);p.setColor(0xffffffff);p.setTextSize(Ui.dp(getContext(),14));c.drawText(done?"✓":name.substring(0,1).toUpperCase(Locale.ROOT),q.x,q.y-(p.ascent()+p.descent())/2,p);p.setColor(dark?0xffeeeeee:0xff25212b);p.setTextSize(Ui.dp(getContext(),10));if(name.length()>12)name=name.substring(0,11)+"…";c.drawText(name+(n.optInt("user_id")==me?" (eu)":""),q.x,q.y+r+Ui.dp(getContext(),12),p);}
    }
}
