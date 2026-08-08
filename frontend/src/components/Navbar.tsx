import React from 'react';
import { Shield, LogOut, User as UserIcon, Bell } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export const Navbar: React.FC = () => {
  const { user, logout } = useAuth();

  return (
    <header className="h-16 bg-[#111827] border-b border-[#1F2937] px-6 flex items-center justify-between sticky top-0 z-40">
      <div className="flex items-center space-x-3">
        <div className="w-9 h-9 rounded-lg bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-blue-400">
          <Shield className="w-5 h-5" />
        </div>
        <div>
          <h1 className="text-lg font-bold tracking-tight text-white flex items-center gap-2">
            Sentinel<span className="text-blue-500">SOC</span>
            <span className="text-[10px] uppercase font-mono px-2 py-0.5 rounded bg-blue-900/40 border border-blue-700/50 text-blue-300">
              Autonomous
            </span>
          </h1>
        </div>
      </div>

      <div className="flex items-center space-x-4">
        <button className="p-2 text-gray-400 hover:text-white rounded-lg hover:bg-gray-800 transition-colors relative">
          <Bell className="w-5 h-5" />
          <span className="absolute top-1.5 right-1.5 w-2 h-2 bg-blue-500 rounded-full animate-pulse"></span>
        </button>

        <div className="h-6 w-[1px] bg-gray-800"></div>

        <div className="flex items-center space-x-3">
          <div className="w-8 h-8 rounded-full bg-gray-800 border border-gray-700 flex items-center justify-center text-gray-300">
            <UserIcon className="w-4 h-4" />
          </div>
          <div className="text-sm">
            <p className="font-medium text-gray-200 leading-tight">{user?.username || 'Analyst'}</p>
            <p className="text-xs text-gray-500 uppercase tracking-wider">{user?.role || 'SOC Role'}</p>
          </div>
        </div>

        <button
          onClick={logout}
          className="p-2 text-gray-400 hover:text-red-400 rounded-lg hover:bg-red-500/10 transition-colors"
          title="Sign Out"
        >
          <LogOut className="w-5 h-5" />
        </button>
      </div>
    </header>
  );
};
