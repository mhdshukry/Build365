<?php
namespace App\Http\Controllers;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Validation\Rules\Password as PasswordRule;
use Illuminate\Validation\ValidationException;
use Spatie\Permission\Models\Role;
use Spatie\Permission\Models\Permission;
class AuthController extends Controller {
 public function bootstrap(Request $request){$user=$request->user();return response()->json(['setup_required'=>$user?false:!User::exists(),'csrf_token'=>csrf_token(),'user'=>$user?->only(['id','name','email']),'session'=>$user?$this->session($request)->getData(true):null,'database'=>config('database.connections.mysql.database'),'data_mode'=>'database']);}
 public function setup(Request $request){
  abort_unless(app()->environment(['local','testing'])&&in_array($request->ip(),['127.0.0.1','::1'],true),403,'Initial setup is available only on the local server.');
  $data=$request->validate(['name'=>'required|string|max:255','email'=>'required|email|max:255','password'=>['required','confirmed',PasswordRule::min(12)->letters()->numbers()],'company_name'=>'required|string|max:200','branch_name'=>'required|string|max:150']);
  $lock='build365-setup-'.DB::connection()->getDatabaseName();abort_unless((int)DB::selectOne('SELECT GET_LOCK(?,5) acquired',[$lock])->acquired===1,409,'Setup is already running.');
  try{abort_if(User::exists(),409,'Initial setup has already been completed.');$user=DB::transaction(function()use($data){$company=DB::table('companies')->insertGetId(['code'=>'COMP-001','name'=>$data['company_name'],'base_currency'=>'LKR']);$branch=DB::table('branches')->insertGetId(['code'=>'HEAD','name'=>$data['branch_name'],'company_id'=>$company]);$user=User::create(['name'=>$data['name'],'email'=>$data['email'],'password'=>$data['password']]);$role=Role::findOrCreate('Super Administrator','web');$role->syncPermissions(Permission::where('guard_name','web')->get()->reject(fn($permission)=>\App\Services\BusinessAuthority::sensitive($permission->name)));$user->assignRole($role);DB::table('user_branches')->insert(['user_id'=>$user->id,'branch_id'=>$branch]);return $user;});}finally{DB::select('SELECT RELEASE_LOCK(?)',[$lock]);}
  Auth::guard('web')->login($user);$request->session()->regenerate();return $this->session($request);
 }
 public function login(Request $request){$data=$request->validate(['email'=>'required|email','password'=>'required|string']);$user=User::where('email',$data['email'])->first();if(!$user||!$user->active||($user->locked_until&&strtotime($user->locked_until)>time())||!Hash::check($data['password'],$user->password))throw ValidationException::withMessages(['email'=>'The credentials are incorrect or the account is unavailable.']);abort_if($user->mfa_secret_encrypted,403,'This account requires MFA verification; contact the administrator.');Auth::guard('web')->login($user);$request->session()->regenerate();$user->forceFill(['last_login_at'=>now()])->save();return $this->session($request);}
 public function session(Request $request){$user=$request->user();abort_unless($user,401);return response()->json(['user'=>$user->only(['id','name','email']),'roles'=>$user->getRoleNames(),'permissions'=>$user->getAllPermissions()->pluck('name'),'branches'=>$user->hasRole('Super Administrator')?DB::table('branches')->where('active',1)->get(['id','name','code']):DB::table('branches')->join('user_branches','user_branches.branch_id','=','branches.id')->where('user_branches.user_id',$user->id)->get(['branches.id','branches.name','branches.code']),'company'=>DB::table('companies')->first(['id','name']),'sample_data_present'=>DB::table('companies')->where('code','SAMPLE')->exists(),'csrf_token'=>csrf_token()]);}
 public function logout(Request $request){Auth::guard('web')->logout();$request->session()->invalidate();$request->session()->regenerateToken();return response()->noContent();}
 public function forgot(Request $request){$request->validate(['email'=>'required|email']);Password::sendResetLink($request->only('email'));return response()->json(['message'=>'If the account exists, a reset link has been sent through the configured mail service.']);}
 public function reset(Request $request){$request->validate(['token'=>'required','email'=>'required|email','password'=>['required','confirmed',PasswordRule::min(12)->letters()->numbers()]]);$status=Password::reset($request->only('email','password','password_confirmation','token'),fn($user,$password)=>$user->forceFill(['password'=>$password,'remember_token'=>\Illuminate\Support\Str::random(60)])->save());if($status!==Password::PASSWORD_RESET)throw ValidationException::withMessages(['email'=>__($status)]);return response()->json(['message'=>'Password reset. Sign in with your new password.']);}
}
